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
| Question | `?` | Show the question without a symbol. |

Long work uses one progress line on terminal stderr. It starts after 300 ms,
uses the next-action arrow, and cycles its final dots as `.`, `..`, and `...`.
Animate only when both stdout and stderr are terminals and the command prints
human-readable output. It clears before the final result prints. When progress
cannot animate outside CI, print one static ASCII next-action line. This
includes a piped stdout stream and `--json`; JSON stays unchanged on stdout.
Do not animate with `NO_COLOR`, with a missing or dumb `TERM`, in a non-UTF-8
locale, or in CI. CI prints no progress line.

Do not use bullet symbols, including `•`, or hyphen bullets. Use `→` for each
next action. Wrap later lines under the action text. Keep the words and data
when symbols are unavailable.

Use the UTF-8 symbols only when the output stream is a terminal, `TERM` is set
to a usable value, the effective locale declares UTF-8, and `NO_COLOR` is not
set to a non-empty value. In all other cases, use ASCII. This project treats
non-empty `NO_COLOR` as a request for plain ASCII as well as no ANSI color.
An empty `NO_COLOR` value has no effect.

## Color

Use color for state words and for values with a known role. Keep ordinary prose
uncolored. A state word is colored only where it *is* the state: a state cell,
a state field, or a value that is exactly the state word. Inside a sentence it
keeps the text color, so "Part of this host's setup is not running" never shows
*running* in green (#833). Color does not replace the state word or the state
mark.

| Role | Truecolor | ANSI light / dark | Examples |
| --- | --- | --- | --- |
| Running, ready, connected | Green `#22882a` | `32` / `92` | `running`, `ready`, `connected` |
| Stopped, idle, unknown | Cyan `#23828a` | `36` / `96` | `stopped`, `idle`, `unknown` |
| Waiting or needs attention | Yellow `#897422` | `33` / `93` | `waiting`, `pending` |
| Failed or refused | Red `#da3636` | `31` / `91` | `failed`, `refused` |
| Names | Blue `#3475cf` | `34` / `94` | peer, node, server, and device names |
| Sizes | Magenta `#b538de` | `35` / `95` | byte counts and human sizes |
| Addresses | Teal `#21846c` | `36` / `96` | IP addresses and endpoints |
| Paths | Amber `#a9652a` | `33` / `93` | files, directories, and sockets |

Web CLI mockups use the same approved truecolor accents in both themes. This
palette meets the contrast target on both black and white backgrounds. Copy
these custom properties into the mock output container; set its foreground
and background separately.

| Role | CSS property | Light mock | Dark mock |
| --- | --- | --- | --- |
| Running, ready, connected | `--cli-running` | `#22882a` | `#22882a` |
| Stopped, idle, unknown | `--cli-stopped` | `#23828a` | `#23828a` |
| Waiting or needs attention | `--cli-waiting` | `#897422` | `#897422` |
| Failed or refused | `--cli-failed` | `#da3636` | `#da3636` |
| Names | `--cli-name` | `#3475cf` | `#3475cf` |
| Sizes | `--cli-size` | `#b538de` | `#b538de` |
| Addresses | `--cli-address` | `#21846c` | `#21846c` |
| Paths | `--cli-path` | `#a9652a` | `#a9652a` |

```css
.cli-preview[data-theme="light"] {
  --cli-running: #22882a;
  --cli-stopped: #23828a;
  --cli-waiting: #897422;
  --cli-failed: #da3636;
  --cli-name: #3475cf;
  --cli-size: #b538de;
  --cli-address: #21846c;
  --cli-path: #a9652a;
}

.cli-preview[data-theme="dark"] {
  --cli-running: #22882a;
  --cli-stopped: #23828a;
  --cli-waiting: #897422;
  --cli-failed: #da3636;
  --cli-name: #3475cf;
  --cli-size: #b538de;
  --cli-address: #21846c;
  --cli-path: #a9652a;
}
```

For example, render a state with `color: var(--cli-running)`. Use no color in
plain-output examples. The terminal still selects its approved ANSI 16-color
role when truecolor is unavailable.

Use the balanced truecolor palette when `COLORTERM` is `truecolor` or `24bit`.
Each listed color meets the WCAG 2.2 AA contrast minimum of 4.5:1 against black
and white. Tests check every truecolor role against both backgrounds. Use the
16-color palette when truecolor is not available. If the final `COLORFGBG`
index is `7` or `15`, use normal ANSI colors for a light background. Use bright
ANSI colors for a standard dark background or when the background is unknown.
ANSI RGB values come from the terminal theme, so their contrast can vary. Color
is an accent; state words and values remain readable without it. Do not use
color when the output is not a terminal, `TERM=dumb`, the locale is not UTF-8,
or `NO_COLOR` is non-empty. CI uses the 16-color palette but turns off truecolor,
progress, and OSC 8 links.

The *label* tone (#833, owner 2026-12-09) mutes what frames a value rather
than the value itself: labels in label/value blocks, uppercase table headers,
table and card frames, sub-headings inside a body, and the default hint of a
question such as `(y/N)`. Truecolor uses grey `#767676`, which measures 4.54:1
on white and 4.62:1 on black. Terminals without truecolor use SGR 2 (faint),
whose contrast depends on the theme; check it on macOS Terminal.app when the
look changes. Keep state marks, state words, names, sizes, addresses, paths,
errors, and values at full contrast.

`NO_COLOR` is an established convention for disabling ANSI color. `FORCE_COLOR`
is a separate, informal convention that can force color in pipes. This CLI does
not implement `FORCE_COLOR`; the approved plain-output rule takes priority.
`COLORTERM` identifies terminals that request truecolor. The 16-color values
remain the fallback when that capability is absent.

## Modern output (#833, owner approved 2026-12-09)

The owner asked for "the CLI like modern output style with good formatting and
colours everywhere" and approved this look from before/after screenshots.

- **Headline.** The answer or question line after its mark is bold (SGR 1). It
  takes weight, not color; only its mark is colored.
- **Indentation.** Detail blocks sit under their headline, indented two spaces.
  Labels are padded to the longest label plus two spaces. One blank line
  separates the headline, each block, and the next actions.
- **Literals.** Something to type or compare is bold: a command in a next
  action, an approval code, a release ID.
- **Next actions.** The `→` takes the attention color; the action text stays
  plain, and a command in it is bold.
- **Links.** A visible HTTP or HTTPS URL is underlined in the name color and
  carries OSC 8 where the terminal check allows. A URL inside a sentence or a
  value stays where it is. A *call-to-action* URL (approve, open, sign in) goes
  in its own small card: a frame around only the link, one space on each side
  and nothing after it, so a double-click or a drag selects just the URL. A
  card wider than the terminal prints the bare URL instead. Without Unicode
  the card uses `+`, `-` and `|`. Owner, verbatim: "the link should be in its
  own ascii card / only the links that are calling to action btw, not in-line
  links that are really part of a sentence."
  Keeping sentence URLs inline means no copy changes around them: "Add this
  Mac to https://…", "Could not reach https://…" and the `Server` row keep
  their words (Q6, owner 2026-12-09: "5 and 6 agreed").
- **Questions.** A question starts with the `?` mark in the attention color,
  the question in bold, then the default in the label tone: `? Continue? (y/N)`.
  A typed-word confirmation shows the word in the failure color. Every yes/no
  and type-a-word question goes through the shared helper.
- **Tables.** The approved bordered shape stays. The frame and the uppercase
  header take the label tone. A state cell shows its mark before its word, such
  as `● running` or `✗ failed`.
- **One implementation per language.** Rust output goes through
  `infraternal_plugin_api::present` and the CLI result renderer. The POSIX
  installer has one helper block with the same detection order.

## Terminal detection

Check the output stream that receives the message. A TTY check decides whether
the stream is interactive. Treat a missing or empty `TERM`, or `TERM=dumb`, as
plain output. Use `LC_ALL`, then `LC_CTYPE`, then `LANG` to decide whether the
effective locale declares UTF-8. Use `COLORTERM` to choose truecolor. Use
`COLORFGBG` only when it names a standard light or dark background for the
16-color palette. CI disables progress, OSC 8 links, and truecolor. It keeps
the approved Unicode symbols and 16-color role accents.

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
- Use one arrow-led line with cycling dots on terminal stderr for long steps.
  Animate only when both stdout and stderr are terminals and the output is not
  `--json`. Keep animation off in pipes, CI, non-UTF-8 locales, and with
  non-empty `NO_COLOR`. Show one static ASCII line when those fallback modes
  disable animation, except in CI.
- Add OSC 8 links to visible HTTP and HTTPS URLs only when the terminal check
  identifies support. Keep the full URL visible in every mode.
- Use truecolor accents when `COLORTERM` advertises them. Fall back to the same
  semantic role colors on terminals without truecolor.
- Remove bullet markers from next actions and elevation prompts.
- Disable state symbols, Unicode frames, and ANSI color for pipes, dumb or
  missing terminal metadata, non-UTF-8 locales, and non-empty `NO_COLOR`.
- Use the role-color table for state words, names, sizes, addresses, and paths.
- Use the label tone for labels, table headers, frames, and question hints.
- Put call-to-action URLs in their own link card; keep sentence URLs inline.
- Check the truecolor accents against light and dark terminal backgrounds.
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
WCAG 2.2 describes the 4.5:1 contrast target for normal text; the truecolor
palette uses that target against black and white backgrounds. These examples
support keeping human output readable and making optional behavior explicit.

- [Command Line Interface Guidelines](https://clig.dev/)
- [NO_COLOR convention](https://no-color.org/)
- [FORCE_COLOR proposal](https://force-color.org/)
- [Cargo terminal configuration](https://doc.rust-lang.org/cargo/reference/config.html#term)
- [Rust `IsTerminal` documentation](https://doc.rust-lang.org/std/io/trait.IsTerminal.html)
- [OSC 8 terminal hyperlink notes](https://iterm2.com/feature-reporting/Hyperlinks_in_Terminal_Emulators.html)
- [OSC 8 support detection convention](https://github.com/zkat/supports-hyperlinks)
- [Terminal truecolor conventions](https://github.com/termstandard/colors)
- [WCAG 2.2 contrast minimum](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)
- [GitHub CLI formatting](https://cli.github.com/manual/gh_help_formatting)
- [GitHub CLI configuration](https://cli.github.com/manual/gh_config)
- [uv CLI reference](https://docs.astral.sh/uv/reference/cli/)
- [uv environment variables](https://docs.astral.sh/uv/configuration/environment/)
