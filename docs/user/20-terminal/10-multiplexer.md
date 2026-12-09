<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Former slugs: multiplexer -->
<!-- Role: the page behind the ? in the "switch to the Infraternal Multiplexer" notice (D315, #251). Published at /docs/terminal/multiplexer/. A setting has its own heading, named like its Settings title (D317), with its default only in that heading's [!FACTS]. Reading aids used here: GitHub-style alerts, [!WHY] reasoning blocks, [!FACTS] quick facts (the "?" preview), a quote, and [^n] citations (docs-extras.ts). -->
# The Infraternal Multiplexer

Infraternal keeps every terminal alive on its host, so you rarely need tmux or Zellij on top of it.

## What it does for you

> [!FACTS]
> Every terminal is a session that keeps running on its host. Close the tab, lose the connection or upgrade Infraternal: the shell goes on.

Every terminal you open in Infraternal is a **session**. A session keeps your shell running on the host, whatever happens to the screen you are looking at. That is the job of a multiplexer, so Infraternal has one built in.

- **Sessions survive disconnects.** Close the tab, lose the connection, lock the phone or put the laptop to sleep. The shell and everything in it keep going on the host. Open the app again and the window shows the screen where you left it, then catches up with the live output.
- **Sessions survive upgrades.** Each session has its own small process, separate from the Infraternal agent (the program that runs on each host). The agent can upgrade and restart without ending your shells.
- **The same session on every device.** Start a build on the laptop, look at it from the phone.
- **Windows, not prefix keys.** You open sessions as windows in Console. There is no prefix key to learn, and no status bar drawn inside the terminal.

![Console showing the example hosts, with a home-server terminal beside the list on desktop.](figure:sessions-windows "Open a session from Console to give it its own window.")

## Why you may want to switch

If your shell starts tmux[^tmux] or Zellij[^zellij] by itself (a line in `~/.zshrc`, `~/.bashrc` or your fish config), every Infraternal terminal ends up as a multiplexer inside a session. That means two scrollbacks, two sets of keys and two things that can hold on to a screen.

> [!WHY] Why most people do not need the second layer
> Sessions already keep your shell alive. What tmux or Zellij add on top is mostly what a session gives you without them: a shell that outlives the screen, and the same shell from another device.
>
> Running both costs you something every day (two scrollbacks, two sets of keys) and buys you little, so Infraternal offers to remove the second layer. It never does so on its own.

### The question Infraternal asks

When Infraternal sees tmux or Zellij start automatically in a new terminal, it asks once for that host:

> tmux started automatically. Would you like to switch to the Infraternal Multiplexer instead?

![The question over a terminal on the home server, with a tick, a cross and a question mark. The tick is pressed, the exact change is shown, it is confirmed, and Restore puts the original line back.](figure:multiplexer-switch+clip "Answering the question: the tick shows the exact change first, and Restore puts the original line back.")

| Button | What it does |
|---|---|
| ✓ | Switches. Infraternal shows you the exact change first and edits the file only after you confirm. |
| ✗ | Keeps tmux or Zellij as it is, and does not ask again on this host. |
| ? | Opens this page. |

### Offer to switch

> [!FACTS]
> On by default. Asks once per host when tmux or Zellij starts by itself in a new terminal. Turn it off for everyone, or for one host.

You find it in Settings under Multiplexer.

## How switching works

> [!FACTS]
> One line changes: a condition in front of the command that starts tmux or Zellij. You confirm it first, and you can restore the original line.

Every Infraternal session sets the variable `INFRATERNAL_SESSION`. Switching adds one condition in front of the line that starts the multiplexer, so that line runs only when the variable is empty:

```sh
# before
exec tmux new-session -s main
# after
[ -n "$INFRATERNAL_SESSION" ] || exec tmux new-session -s main
```

Only Infraternal terminals change. An SSH login from another terminal, a console, or any shell without the variable still starts tmux or Zellij as before. You can also start either one by hand in any terminal, whenever you like.

> [!WHY] Why a condition and not a rewrite
> The line stays where you wrote it, with the same command, so everything else about your startup keeps working. Only the terminals that Infraternal started skip it. If you ever stop using Infraternal, the line still does what it did before.

### What stays untouched

> [!IMPORTANT] Nothing changes without your say
> Infraternal never changes how your shell starts without asking: no wrappers, no hidden environment tricks. It changes the one line you confirmed, and it keeps the file's permissions and line endings.

### Which files it can edit

Infraternal edits these startup files in your home directory, when the multiplexer is started by a line of its own (optionally with `exec`):

- bash and sh: `.bashrc`, `.profile`, `.bash_profile`, `.bash_login`
- zsh: `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`
- fish: `config.fish` and `conf.d/*.fish`

> [!NOTE] More involved startup files
> If your startup is more involved (several commands on one line, redirections, files that load other files), Infraternal does not guess. The ✓ button then copies the condition, and you place it yourself.

## Undoing a switch

After a switch, the notice offers **Restore** with the file's name. It puts the original line back, and only that line, so other edits you made to the file since are kept.

> [!NOTE] When a restore is refused
> If that line is no longer there exactly as Infraternal wrote it, or appears more than once, nothing is changed and you are told. The switch itself is refused the same way when the file changed after Infraternal looked at it.

> [!TIP]
> To undo by hand, delete `[ -n "$INFRATERNAL_SESSION" ] || ` from the front of the line.

## Sessions from the command line

The app is where you use sessions. The `infraternal` command is for automation: scripts, and AI agents such as Claude or Codex that need to start a build, watch it and read its output. It never attaches you to a session.

### The sessions commands

| Command | What it does |
|---|---|
| `infraternal sessions [<host>]` | List sessions |
| `infraternal sessions new <host> --name <n> [-- cmd]` | Start a session |
| `infraternal sessions send <host>:<session> '<text>'` | Type into a session |
| `infraternal sessions read <host>:<session> --last N` | Read recent output |
| `infraternal sessions wait <host>:<session> --until-idle 2s` or `--match '<regex>'` | Wait for a quiet moment, for text, or for either |
| `infraternal sessions watch <host>:<session>` | Follow the output as it comes, read-only |
| `infraternal sessions rename <host>:<session> <name>` | Give a session another name |
| `infraternal sessions close <host>:<session>` | End a session |
| `infraternal sessions mcp` | Offer sessions to AI agents as an MCP server. These tools will move into [`infraternal mcp`](/docs/reference/remote-actions/)[^mcp] |

Every command takes `--json`, and `infraternal skill sessions wait` (or any other command) prints a short guide to it. Use `local` for the host you are on.

> [!TIP] Run a command and wait for it
> `sessions send` prints the output cursor before what you typed. Pass it to `sessions wait --from <cursor>` and the wait looks only at output that came after, so an old prompt cannot end it early.

### Put a session on your screen

`infraternal windows` puts sessions on the screen of the device you are using, from a terminal on the host.

| Command | What it does |
|---|---|
| `infraternal windows` | List the windows on your screen |
| `infraternal windows open <host>:<session> [--beside \| --below [<window>]] [--note '…'] [--workspace <name>]` | Show a session in a window. `--beside` or `--below` alone places it next to the window you ran the command in |
| `infraternal windows focus <host>:<session>` | Give that window the keys |
| `infraternal windows close <host>:<session>` | Close its window. The session keeps running |

> [!FACTS]
> Only the device you used last acts. A new window never takes the keys. With no device open, the request waits for the next one you open.

- **The device you used last.** Your other devices list the window too, but keep their own layout.
- **Nothing steals the keys.** A new window shows a short highlight and its note, and the window you are typing in keeps the keyboard. Only `windows focus` moves it.
- **No device open?** The command says "Queued, will show when you next open infraternal." A later command for the same session replaces the waiting one.
- **Out of sight? A nudge, not a scroll.** When the new window lands past the edge of the row, the row stays where it is and a small badge on that edge points at it. Click the badge to bring the window into view. The keys stay where they were.
- **On a phone too.** A phone places the window the same way. The page you are on stays; swipe or press › to see the new one.

### The tmux commands it understands

AI agents already know tmux commands, so `infraternal tmux` answers a small subset of them on the same sessions:

| tmux command | What runs |
|---|---|
| `new-session -d -s <name> [cmd]` | `sessions new local --name <name>` |
| `send-keys -t <name> '<text>' Enter` | `sessions send`; key names such as `Enter`, `Tab`, `Escape`, `C-c` and the arrows are typed as keys, and `-l` sends every word as text |
| `capture-pane -p -t <name> [-S -<lines>]` | `sessions read --last <lines>` |
| `list-sessions` | `sessions` |
| `kill-session -t <name>` | `sessions close` |
| `split-window [-h \| -v] [cmd]` | A new session, put beside (`-h`) or below (`-v`) the window you ran it in |

Anything else fails with a clear "not supported", and attaching is never part of it.

### What needs approval

> [!IMPORTANT] Your own sessions only
> Within your own sessions on the same host and account there are no prompts. Anything that reaches another host or account is refused unless an access rule allows it and it is approved.

### What works today

> [!WARNING] Under review
> A command appears in `infraternal --help` only once it works. The startup question and its ✓ ✗ ? buttons are live. Access rules and approval for another host or account are not built yet, so those requests are refused. Run `infraternal --help` on your host to see what is available today.

[^tmux]: [tmux, a terminal multiplexer](https://github.com/tmux/tmux/wiki): the multiplexer many people start from their shell's startup file.
[^zellij]: [Zellij, a terminal workspace](https://zellij.dev/): the other multiplexer the question looks for.
[^mcp]: [Model Context Protocol](https://modelcontextprotocol.io/): how an AI agent is offered tools and data.

---

Behind this page: D44 and D223 (the docs are served by each instance), D314 (the `sessions` commands and the tmux subset), D493 (`infraternal windows`), D315 (the startup question and its buttons). Tracked on issues #251 and #797.
