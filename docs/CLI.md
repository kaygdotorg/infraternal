<!-- Describes the metadata-driven infraternal CLI contract and generated skills. -->
# Command line interface

The CLI command tree, help text, and generated skills are adapters over the
registered action definitions (D16, D202). A plugin compiled out of a binary
has no registered command path. Each action supplies its concise description,
usage guidance, ordered steps, input and output JSON Schemas, examples, and
safety notes.

## Human and JSON output

Commands lead with the answer and show details in short aligned blocks.
Follow-up actions start with `→` on capable terminals and `->` in plain output.
UTF-8 terminals can draw table borders and frame related details. Piped output
uses plain ASCII and keeps the same words and values. `NO_COLOR` disables color
and Unicode marks. Width comes from the terminal, then `$COLUMNS`, then 80,
with a maximum of 100 columns. Long URLs and other unbroken values stay
copyable. Failures go to standard error. See
[`docs/design/CLI-STYLE.md`](design/CLI-STYLE.md) for the full terminal rules.

Every command, including hidden internal ones, accepts `--json`. JSON is one
compact line per result on standard output, also for failures and usage
errors, so a stream of results can be read line by line:

```json
{"schema_version":1,"command":"remove-host","ok":false,"state":"refused",
 "message":"infraternal remove-host needs --server and <HOST>.",
 "next":["infraternal remove-host --help"],"next_step":"infraternal remove-host --help",
 "error":{"code":"usage","argument":"--server","detail":"..."},"data":{}}
```

Fields are only ever added within `schema_version` 1; removing or renaming one
bumps the version. `ok` is true exactly when the exit code is 0. `error` is
present exactly when `ok` is false: `code` is stable, `argument` names the
argument at fault and never its value. `next_step` repeats the first entry of
`next`. `data` is shaped by the action's output schema. States are `ready`,
`running`, `restarting`, `stopped`, `pending`, `unavailable`, `refused`, `failed` and
`unknown`. A test walks the whole command tree and fails when a command lacks
`--json` or prints anything that is not this envelope.

## Commands

`infraternal --help` and `infraternal <command> --help` are the authority for
flags and wording. This is the map:

| Command | For |
|---------|-----|
| `status` | what runs on this host; exits 5 when an installed service is down |
| `skill` | the generated instructions for AI agents (below) |
| `sign-in <server>` | authorise this device on a server with a passkey |
| `hosts list`, `hosts add`, `hosts remove`, `hosts forget` | manage the hosts a server admits |
| `remove-host <HOST>` | remove a host (needs `--server`) |
| `sessions` | saved-session automation on this host (below) |
| `up <server>` | join this Linux host to a server (Macs from the next release, D544) |
| `uninstall --agent`, `--server`, `--all` | remove the infraternal agent, the server, or both from this device; alone, `uninstall` lists what is installed and the command for each, changes nothing and exits non-zero (below) |
| `permissions` | on a Mac: check Local Network, Screen Recording and Accessibility, and on a terminal guide each one that is off |
| `agent join`, `agent run` | enrol this host and keep the infraternal agent connected |
| `agent move-to-system` | move this account's Linux user service to the system service, keeping the host: approve the printed link with your passkey, then type the password for sudo, doas or su (sealed in the terminal, never sent readable). Needs a `hosts:write` sign-in and closed terminals; the session directory is kept, not moved. `--dry-run` only checks and shows the steps (#795). On NixOS the system service comes from the infraternal NixOS module, so add that first (next row) |
| `agent nixos-module` | print the NixOS module that declares the infraternal agent system service: save it with `infraternal agent nixos-module \| sudo tee /etc/nixos/infraternal-agent.nix`, add `imports = [ ./infraternal-agent.nix ];` and run `sudo nixos-rebuild switch`. The service runs the agent's own binary in /var/lib/infraternal, so agent updates need no rebuild. Remove the import and rebuild to remove the service (#795) |
| `mesh status`, `mesh up`, `mesh down` | this host's Mesh node |
| `mesh peers`, `mesh routes` | this host's mesh peers and routes (Linux only for now; a Mac has `mesh status`, `mesh up` and `mesh down`) |
| `publish`, `unpublish` | expose a local service through the node proxy |
| `server` and `server init`, `setup-token`, `channel`, `release`, `update`, `restart`, `mesh`, `roster` | run and manage the server |

## Command shape

Bare `infraternal` is the same overview as `infraternal status`, plus one line
pointing to `--help` (a host with nothing installed is told how to join or
to run a server). A group typed alone, such as `infraternal mesh`, lists its
commands. `status` exits 5 when an installed service is not running.
A service in an automatic restart loop reports `restarting`, with
"Restarting repeatedly" in its component row, its last observed exit status
or signal (or an explicit unavailable value), and a `journalctl` next step for
its system or user manager. Recent repeated starts are treated as unstable
for ten seconds using the manager's monotonic start timestamp; wall-clock
changes cannot shorten that window. Historical restart counts on a stable
process do not change its Running state. Repeated starts without a comparable
monotonic timestamp remain Unknown. Queries use raw properties available to
older systemd clients, without requiring a timestamp-format option.
A server service whose `ExecStart` program is missing (for example after the
downloaded program was moved) says so in its row, with the path, and the first
next step says how to fix it: move the program back, or run `server init`
again in the same scope from the copy it should run (#1123).

Before `infraternal up` asks for anything, it checks the server's address with
one `/healthz` request. When no ready infraternal server answers, the line above
the result says what the request reached: a name that didn't resolve, a refused
connection (nothing on the port), no answer, a certificate for another name, an
untrusted or expired certificate, something that isn't TLS, a connection closed
during the handshake, TLS with no complete HTTP answer, or another web
service's HTTP answer with its status code. When this device can't set up its
own TLS check, it says the problem is local and that the server wasn't
contacted (#1123). The result, its exit code and its JSON stay the same.

Without a server credential, `status` reads local state. With `--server` or one
unambiguous stored server credential, it reads that server's status instead.
Local checks give each unit an independent observation and query deadline; a
stalled unit or manager cannot hide another unit's state. A failed local query
remains Unknown, with a scoped diagnostic next step; it does not by itself
prove the service is down. Retained server data without a readable service
unit is Stopped, exits 5, and asks the operator to restore the service.
Masking, disabling or removing a unit cannot create a Running headline without
evidence of a running service.

Exit codes (D303): 0 done, 1 failed, 2 wrong command line, 3 not allowed,
4 not found, 5 off or unreachable, 6 partly done, 130 interrupted by Ctrl-C
(terminated by SIGINT).

A command that is not built yet is hidden: it is absent from `--help`, from
`infraternal skill` and from the written skill files, and typing it is an
unknown command (D299). It appears again when it works.

Only `infraternal server init` creates a persistent server service. It prints
the installation plan with `--dry-run`. Applying setup asks for confirmation
on a terminal; non-interactive use must pass `--yes`. The top-level help also
lists `server init` as the first server-setup command.

`server init` needs `--system` or `--user` (#1123). With neither, it changes
nothing, for root too, and says what each makes. `--system` (with `sudo`) makes
the server devices use: it runs under its own account, answers on port 443
with your certificate, and sets the server's computer up as a device. `--user`
makes a per-user test server, which has no certificate, doesn't answer on port
443 and doesn't set the computer up as a device; init says so before it asks to
start it. Both print the `sudo ... server init --system` command from
[Install the server](user/10-start/10-install.md#run-server-init). When the
running program is in a folder an account other than root can change, root
won't run it as a service, so they first print the installer command that puts
the release in `/opt/infraternal`. A per-user server ends with the `up` command
that adds the computer as a device: run without `sudo`, since `up` run as root
refuses a program in your home folder. It names the running program only when
`up` would accept it, by the same check `up` makes.

The legacy
`infraternal server install` path remains hidden from help and only prints
migration guidance; it does not create or change a service.

Every server also runs a relay on its host, on IPv4 UDP port 443, with or
without `--remote-listen` (Q15, #1053). The relay runs in the host's
infraternal agent, not in the server process. `--relay-port <port>` moves it
to another UDP port and `--no-relay` turns it off. When `--remote-listen` is
set, a relay port equal to its port is refused at start.

When the relay port is taken or not allowed, the server keeps running without
a relay and logs an error with the cause that names both flags. A Linux
system server installed with `server init --system` runs without root and
gets the port from systemd's `infraternal-server-relay-udp.socket`; without
that socket it runs no relay and says to reinstall with
`sudo infraternal server init --system`, or pass `--no-relay`. A foreground
server without root can still run the relay on a port above 1023. On Linux,
nodes that cannot reach the relay's UDP socket can connect through
`/remote/mesh-relay` on the server's existing public HTTPS origin.
`infraternal server init --system` writes the persistent host-firewall rule
for the relay port. A direct `infraternal server` binds the socket but does
not change firewall state.

While first-owner setup is open, run `infraternal server setup-token` on the
server host. Use `sudo infraternal server setup-token` for a system service.
Each request replaces the previous token. Restart clears any unspent token.
Enter the token on the server's setup screen to create the owner's passkey.
Clients can read the setup state and exact command through `POST /auth/status`
with the JSON body `{}`. Before setup, a foreground server or a user
service shows a command that starts with `cd` to its data directory, because
the CLI cannot find that directory by itself. An installed system service
shows `sudo infraternal server setup-token`: the CLI reads its directory
from the unit file, so the public page does not name it.

`--data` always selects the server data directory when supplied. Without it,
server commands that read or create server data use the `--data` path recorded
by an installed system service, including its effective drop-ins. If no system
service records a path, they use `./data`. A setup-token command that cannot
read its selected directory prints one line with the matching `sudo` command.

`server init` never depends on the directory it runs in (D395). When the
unit it would write already exists, init keeps that unit's `--web-root` (or
its absence), so a re-run on an unchanged install plans the same unit and
changes nothing, even with `--force`. `--system` also reuses the data folder
an installed system server records under another name, as before. The
server's data folder is
`$XDG_STATE_HOME/infraternal` (else `~/.local/state/infraternal`) per user on
Linux, and `/var/lib/infraternal/server` system-wide on Linux (D436), owned by
the server account. The server runs on Linux only.
The shared base keeps its traversal permissions, and the infraternal agent
keeps its paths and the existing system command link. An empty or relative
`XDG_STATE_HOME` is ignored, as the XDG specification says. Without
`--web-root`, a fresh install uses the `web/` folder beside the `infraternal`
binary (the release bundle layout) when it exists, and otherwise leaves the
flag out. A relative `--data` or `--web-root` is refused, and the error names
the absolute path to pass instead. `--system` needs root, except with
`--dry-run`; without `--system`, init installs a per-user service, for root
too. Root runs what a system install writes (the server and firewall
units and the command link all name the running binary, which init does not
copy), so a real `--system` install, or root's own per-user one, refuses a
binary another account could replace: the file and every folder above it must
be owned by root and not writable by group or others (a sticky folder such as
`/tmp` counts as protected). The web folder the unit serves (`--web-root`, or
the `web/` beside the binary) is held to the same rule, and so is everything
inside it: every folder and file must be owned by root and not writable by
group or others, and it may contain no links, because whoever can change a
served file can run their own script in a signed-in administrator's page.
Move the release folder somewhere only root can change, such as
`/opt/infraternal`, and run init from there; `--dry-run` prints a warning
instead (#146). A real install creates a missing data
folder with mode 0700.
`--dry-run` prints the resolved `Data folder` and `Web folder` as absolute
paths. The rules live in `crates/infraternal/src/install_paths.rs`.

An existing install moves to the standard folder too (D395, amended
2026-11-15). When the unit records a different `--data` and you do not pass
`--data`, `server init` moves the server data (database with its WAL and
SHM files, identity, SSH trust and the mesh key) and rewrites the associated
`ExecStart` paths in the unit and its drop-ins. Pass
`--data <current folder>` to keep a folder where it is. `--dry-run` prints the
move first: the two folders, the method, and the unit files it rewrites.
The move stops the service and copies its data into a private staging folder.
It syncs the copy, verifies file contents and metadata, publishes the checked
firewall policy, and then switches the unit and its drop-ins. The effective
`ExecStart` is switched last. The old path remains available until the new
server answers its health check and the main process reported by systemd confirms
the open database's path, device and inode over the private control socket.
A fresh challenge ties the HTTP response to that same process.
Across filesystems, or after an unconfirmed startup, init keeps a dated,
read-only backup and prints its location. Otherwise,
init reopens the configured destination and renews the database and HTTP proof
just before removing the original. An inconclusive check leaves the original
available, possibly at the recorded backup path.

After confirmation, init loads recovery hooks on the server unit, stops the
original service, records the request, and asks systemd to start the server.
The systemd job continues if the CLI exits. The next start, including after
reboot, can process a recorded request even if the CLI never submitted its
start. The pre-start hook prepares and selects the destination. The post-start
hook verifies it before systemd reports a successful start. A failure surfaces
as a failed start and leaves the request available for retry. The private journal
records the data paths and identities, staging and backup locations, and
complete unit set. If the moved server
may have accepted writes, recovery keeps both trees and retries the selected
destination. On a combined host that stored server data directly in the
shared base, the same systemd job copies only the server entries into the
private child. The journal tracks each original server entry so recovery can
resume retirement after a partial cleanup. Reserved install paths and the
host firewall policy files stay in the shared base. Other moves that would
take over a shared base are refused before stopping the service. Init also
refuses a destination with unrelated files or a concurrent configuration change, such as a new listen
port, even with `--force`. Use the existing
service flags for relocation and apply changes separately.

Relocation is a no-op for an install already at its standard folder, such as
a combined system server in `/var/lib/infraternal/server`. Ordinary
`server init` still reconciles the service and firewall. Relocation leaves sockets in `/run`
alone. The server's updater (#211) is meant to call the same move while
the service is stopped; `server restart --binary` keeps the service running
and never moves the folder. The server runs on Linux only, so macOS builds
do not include `server` or `server init`.

## The system server on its own account (D436)

On Linux, `sudo infraternal server init --system` installs the server to run
as its own account, `infraternal-server`, without root. The data folder is
always `/var/lib/infraternal/server`. A `--data` somewhere else, a
`--remote-ca-dir` outside the data folder, or a `--name` other than
`infraternal-server` is refused. The accounts, folders,
units and hardening are described in
[deploying a server](operations/deploy.md#the-system-server-on-its-own-account-d436).

Pass `--public-origin https://<server address>` (any public or private domain
name, such as `https://ssh.home.example.org`, with an optional port; IP
addresses are refused because browsers refuse passkeys on an IP address): it is
the address people open in their browser and that devices join. With it,
`server init --system` ends by setting up the server's own computer as a
device: it shows that computer's join link on the terminal and waits for you to
approve it in the browser. On an interactive terminal with no `--public-origin`, `server init` prompts for
the address and re-asks on a bad answer. A bare domain name, such as
`ssh.home.example.org`, is taken as `https://ssh.home.example.org`: the prompt
says so, and the confirmation table shows the address init uses; `http://`, an
IP address, a port without `https://` and a path are refused. `--json`, `--dry-run`, and `--yes`
never prompt. In a non-interactive run (or with `--yes`) without
`--public-origin`, the server still installs, the server's own computer is left
out, and `server init` ends with "This computer was not set up as a device: the
server has no public address." followed by a line naming `--public-origin`. Run
`sudo infraternal up <address>` on that computer later to add it.

**Fresh installs only.** The command installs the server fresh. A data
folder left by a server that ran as root is refused: move it aside first.
Running the command again on an installed server keeps its data and rewrites
only the units that changed.

**Required flags and listen default.** `--listen` defaults to `127.0.0.1:7443`
(loopback only). Set up a TCP port 443 pass-through in front of it before you
run `server init` and open TCP port 443 in the host firewall; see
[Install the server](user/10-start/10-install.md#2-set-up-the-server). Pass
`--tls-cert <cert> --tls-key <key>` so the server ends TLS itself; without
them, `server init` exits 0 and the service restarts in a loop with
`invalid server configuration`. Pass `--public-origin https://<name>` (without
it, setting up the server's own device is skipped). Devices join and connect
through that origin's web port, so no other TCP port is needed (Q15, #1053).
`--remote-listen <address>:<port>` is an optional direct device port; behind
cloud NAT use `0.0.0.0:<port>`, and devices are told the origin's host with
that port. Always pass
`--host-firewall-allow '*,*,tcp,22'` (or your `sshd` port), even over SSH,
because `sudo` with `env_reset` drops `SSH_CONNECTION` (#1057), and pass
`--host-firewall-allow '*,*,tcp,443'` so the default-drop host firewall admits
port 443:

```sh
sudo infraternal server init --system \
  --public-origin https://<name> \
  --tls-cert <cert> --tls-key <key> \
  --host-firewall-allow '*,*,tcp,22' \
  --host-firewall-allow '*,*,tcp,443'
```

**Not for this release (D537).** `--behind-proxy` with `--trusted-proxy` (a
proxy in front ends TLS) and a `--listen` address outside loopback are not
install shapes for this release: every service ends its own TLS, and the
server never binds port 443 itself.

**Removing the server.** `sudo infraternal uninstall --server` takes away what
`server init --system` made, as init recorded it in
`/var/lib/infraternal/server-install.json` (#1064, #1126):

- the unit files that are still the files init wrote: regular files only root
  can change, starting with init's line (a hand-written file, a masked unit or
  any other link at one of those names stays). Triggers (`.path`, `.socket`)
  stop before their services;
- the server's host firewall role, the same way `--host-firewall-off` clears
  it, so the shared table and its loader go only when no infraternal agent
  policy remains;
- the `infraternal` command's copy in `/usr/local/lib/infraternal` and its
  `infraternal.previous`, while each is still a file only root can change (a
  copy a server update published since is the server's too and goes), the
  `/usr/local/bin/infraternal` link only while it still names that copy, and
  the folder when nothing else is left in it. When the infraternal agent is
  installed on the same device (`up --system`), or the host firewall unit still
  runs that copy at boot for its policy, the copy and the link stay, the result
  says why, and the record then names only them: run `uninstall --server`
  again after removing the infraternal agent to remove them, or use
  `uninstall --all` (below), which does both in that order.

Each file is checked again just before it goes and stays if it changed. If a
step fails, the record stays and running the command again finishes the rest.
Anything else it finds there stays, and the result names it and says why. The
server's data, root's releases and the two accounts stay too; remove them by
hand when you no longer need them. Run it with `--dry-run` first. At a terminal
it asks you to type `Remove`; in a script pass `--yes`. Without a record it
changes nothing. A per-user server (`server init --user`) writes no record, so
`--server` does not remove it; `infraternal uninstall` alone names it.

**Removing everything.** `sudo infraternal uninstall --all` reviews the server
and the infraternal agent's system service together and asks once. It removes
the infraternal agent first, while the server still runs and can confirm the
device is retired, then the server. With the infraternal agent gone, nothing
uses the command copy any more, so the server step removes it in the same pass.
If the infraternal agent step fails, the server is left untouched. If the server
step fails, the result says the infraternal agent was already removed, and
`sudo infraternal uninstall --server` finishes the rest. `--keep-state` keeps
the infraternal agent's enrollment, as it does with `--agent`.

**Seeing what is installed.** `infraternal uninstall` with no scope changes
nothing: it lists the server record, the infraternal agent's system and user
services and a per-user server it finds, with the exact command for each, and
exits non-zero. `--agent`, `--server` and `--all` go one at a time; `--system`
and `--keep-state` belong to `--agent` (`--all` takes `--keep-state`).

**Rolling back an update.** On this server only root rolls back an update
that was already accepted:

```sh
sudo infraternal server update rollback
```

The server must be running, because it restores its own copy of the database.
A stopped server is refused with "The server is not running, so nothing was
rolled back." The command takes
the release folder's lock, asks the server to get ready, then points `current`
at the previous release and tells the server to switch. All of this has
10 seconds. If anything fails before the switch, nothing changes and the server
keeps running the newer release. After the switch the newer release's folder
is removed, so it can be installed again later. There is only one step back:
the previous release is forgotten once it runs. The web app and the API refuse
a rollback on this server and name this command. During the check right after
an update, the server still goes back by itself when the new version fails.

**Release channel.** `infraternal server channel` prints the channel and
`infraternal server release latest` the newest verified release. Both ask the
running server, so they also work as the account the server runs as. Changing
the channel is root's alone on this server:

```sh
sudo infraternal server channel edge
```

The server saves the channel first, then root's release record follows, so the
release helper accepts releases from the new channel. If the second part fails,
the command says so and exits 1; running it again finishes it. `edge` asks for
confirmation as usual. When the server is stopped, root does not open its
database (root-owned database files would lock the server out); start the
server first.

## Adding a Mac: user mode and root mode (#146, D203 C2 as amended 2026-11-20)

Macs can join from the next release (D544). This section describes how joining a Mac will work.

`infraternal up https://infra.example.org` on a Mac joins in **user mode** by
default. Run it as the person who uses the Mac, without `sudo`:

- It asks for your administrator password once, before the approval code, to
  install a small mesh helper (`kayg.infraternal.mesh-helper`). The helper runs
  only when the infraternal agent asks it for something, then exits. It creates
  the mesh network interface, routes the mesh's addresses to it (it refuses if a
  network the Mac already uses overlaps them), and points `/etc/resolver` at the
  agent for `internal` names. Nothing asks for the password again, after a
  reboot or a new login either.
- The infraternal agent runs as you, from
  `~/Library/LaunchAgents/kayg.infraternal.agent.plist`, with its files in
  `~/Library/Application Support/infraternal` and its log in
  `~/Library/Logs/infraternal/agent.log` (D395). `up` shows the full path to
  the installed command. It reads the login shell from `$SHELL`, then from the
  account record. For zsh, bash and fish, it offers to update the right startup
  file. For other shells, it prints a `PATH` line to add by hand.
- Only one account per Mac can use user mode, and not beside root mode.
- A Mac that joined with an older build has the same pieces under `org.infraternal.*`
  names. Run `infraternal up` again: it asks for the administrator password once,
  removes the old helper and the old `LaunchAgent`, and installs the new ones.
  The enrollment and the mesh key stay where they are, so the Mac keeps its
  identity. macOS may ask about Local Network access again, because it tracks
  the program by its new identifier (`kayg.infraternal`); click Allow.
  Removal takes both the old and the new pieces.
- Permissions (D238, #580): on a terminal, `up` names each macOS permission
  that is off in one line, opens its System Settings pane and waits for it,
  and says it is granted only when the process that uses it sees the grant.
  Local Network comes first. If the release includes screen sharing, `up`
  then asks whether to set up Screen Recording and Accessibility for
  `InfraternalCaptureHelper`. `infraternal permissions` runs the same check
  later. With `--json`, a pipe or CI, both only report: nothing is opened and
  macOS shows no prompt. `infraternal permissions` exits 5 while a permission
  is off. macOS also asks, the first time a window is shared, whether the
  capture app may skip its window picker. That question has no Settings pane
  and no way to check it in advance, so the CLI only says to choose Allow.
- To remove it, run
  `infraternal uninstall --agent`
  as the same person. It stops the agent, which drops the mesh interface and
  its routes, removes the helper's resolver file and the helper itself, and
  deletes the files above. It needs no password.

`infraternal up --system https://infra.example.org` keeps **root mode**: a
LaunchDaemon that runs before anyone logs in, for a Mac without a regular
user.

## Generated skills

`infraternal skill` lists the public, working actions registered in this build.
`infraternal skill <command...>` prints one Markdown skill containing front
matter, usage, ordered steps, inputs, the full output JSON Schema, examples,
and safety notes for AI agents. `infraternal skill --write DIR` writes one
`infraternal-<command-path>.md` file per visible action. `--json` wraps the
list, Markdown skill, or written filenames in the same versioned result
envelope. Hidden internal actions are not listed or written.

## Hosted plugin actions

The production Mesh and host-facts descriptors register in the same action
registry as node lifecycle commands. A plugin action that has a CLI command
uses the plugin's own description and instructions: on Linux, `infraternal mesh peers
--help` and `infraternal skill mesh peers` print them. A Mac's CLI has only the
Mesh service's `mesh status`, `mesh up` and `mesh down` for now (#580). Mesh node management
actions such as `mesh.node.rename`, and host-facts reads, have no API scope
yet, so they are not CLI commands and `infraternal skill` does not list them. Skills include the original wire schema references and exact
permission alternatives; destructive actions retain required dry-run guidance.
The `mesh` Cargo feature remains an alias for `plugin-mesh`.

`infraternal sign-in <server>` starts a device approval, prints its browser
link and short code, and waits for a fresh passkey approval. It stores the
resulting server credential in the user's private config directory; the
polling token and API key are never printed. Terminal QR output is a measured
follow-up. Read-only scopes are requested by default; repeat `--scope <scope>`
to request additional authority, which the approval screen displays before the
passkey tap. The stored credential powers hosted actions through
`Authorization: Bearer`. `--server https://…` selects a stored server
credential when more than one is present.

The hosted key actions are `status`, `hosts list`, `hosts add`, `hosts remove`,
`hosts forget` and `sessions list`. Run `infraternal hosts add user@host[:port]`
from a device that can reach the Linux target over SSH. Load your key into your
local SSH agent, or enter the target's SSH password when prompted in a terminal.
Verify the fingerprint with the host operator before accepting a new key.
The target needs HTTPS access to `infraternal.com` and OpenSSH 8.1 or later to
download and verify the server's signed release. The device that runs the command
needs OpenSSH 8.5 or later: setup reads the numeric peer and host key from its
diagnostic log, and an older client waits 30 seconds and then fails. Direct setup refuses configured
SSH proxies. Use `--root` to consent to installing as root. Use a known host key
and a loaded local SSH key when running with `--json`.
If setup stops, run the same command from the same device. The CLI saves the
attempt so it can finish a confirmed setup or remove the files from a failed one.

`hosts remove <id> --dry-run` shows what would be
removed and changes nothing. `hosts remove <id>` first shows that same dry run, asks
`Type yes to confirm`, and only then removes the host and uninstalls its
infraternal agent (D28). `--yes` skips the question for scripts; `--json` and
pipes need it. The owner can use `hosts forget <id>` as soon as a host loses
access and shows pending cleanup. This drops the list entry, stops pending
cleanup and keeps the audit record. The dry run explains how to clean up any
remaining installation on the host. This command also supports `--dry-run` and `--yes`. Inside its `hosts:write` scope the key needs no further passkey tap
(D333); the tap was the key's approval, and every call is audited. Reads are
counted per key and minute rather than logged one row per call.

Hosted actions without an explicit API scope remain unavailable to the CLI;
they cannot bypass authorization or change a temporary local collector.
Their real server handlers, durable switches and subscription topics continue to
run through the generic plugin host. `infraternal server init` remains the only
CLI service-creation path.

With no default features the CLI keeps the action contracts and registry, while
Tokio and SQLx in the plugin API are enabled only by `socket-host`. Node-side
plugin descriptors and bounded action routing do not need those dependencies.

## Credential proxy grants

Run `secrets identity init` as the Unix user who will use the proxy. The
command creates a private proof file and prints the numeric Unix user ID and
public verifier for the grant request. The app device signs the key, host and
user. The proxy needs a trusted device verifier to activate the grant. The proxy checks the enrolled host and the private proof. All
processes with access to that user's proof can share the grant.

Use the grant ID and proxy TLS fingerprint from the approved receipt:

```sh
infraternal secrets use <proxy-mesh-ip> <grant-id> <proxy-fingerprint> <proof-file> <method> <https-url>
```

The CLI checks the fingerprint before sending any proof. It saves the short
credential beside the proof file with owner-only access and renews it when
needed. The proof file and its cache need the same access controls.

New Community keys can reach public and private HTTPS origins by default.
The proxy verifies the server certificate, including for a private address.
The proxy operator can set a key to `listed` to require explicit origin
approval, or to `deny-all` to block use. An origin includes the effective port.

The proxy appends a `Started` audit row before it contacts the service. It appends
the result before it sends a reply. The kernel receives each complete row before
the proxy continues. The proxy syncs groups of rows to disk in the background.
A kernel crash or power loss can lose writes from a group that has yet to sync.
If the log has a `started` row without a result for the same request ID, the
outcome is unknown. Restarting the proxy never repeats that request.

The audit file `audit.jsonl` in the proxy's state folder holds whole rows and then
zero padding that grows in 1 MiB steps. This keeps each disk sync short. The first zero
byte is the end of the log. Use `secrets log` to read it. A tool that reads the raw file
must stop at the first zero byte and skip a last row that has no closing newline.

To renew a proxy's replay history, run `secrets proxy unmark <node>` and
wait for the proxy to confirm the removal. Then run `secrets proxy mark <node>`.
Removal revokes the existing grants and rotates the proxy TLS key. The vault
and audit stay on the node. Ask the app to approve new grants for the new
fingerprint.

## Saved-session automation (D314, #251)

On Linux builds with `plugin-agent`, run these commands from a saved shell in
this host's app terminal, using the same operating-system account:

```sh
infraternal sessions [local]
infraternal sessions new local --name build
infraternal sessions new local --name check -- /bin/sh -c 'make check'
infraternal sessions send local:build 'make check'
infraternal sessions read local:build --last 20
infraternal sessions wait local:build --until-idle 2s --match 'passed|failed'
infraternal sessions watch local:build
infraternal sessions rename local:build release
infraternal sessions close local:build
infraternal windows open local:build --beside --note 'tests running'
infraternal tmux send-keys -t build 'make check' Enter
```

The host's exact hostname also works. A target accepts its saved name or
stable UUID after the colon. Lists retain stable UUID order across pages.
Names contain 1–64 ASCII letters, digits, dots,
dashes or underscores, excluding `.` and `..`. Names survive daemon restarts
in private state; names of live sessions must be unique on that account.
`send` adds no newline and reports only bytes acknowledged written to the PTY.
It never retries an uncertain input write. `new -- …` executes literal program
arguments, preserving empty arguments and metacharacters, through a bounded
private pipe; it does not construct shell source. Without a program it starts
the account's normal login shell. `close` reports that closure was requested;
it does not claim that the process has exited. It requests shutdown of the saved
shell even when a job owns the foreground terminal. An older shim without the
close capability returns an upgrade/recreate instruction. CLI-created sessions retain output
for the existing one-shot exit deadline (up to ten minutes), including programs
that exit before a viewer connects. Other interactive launches keep their existing
ownership and retention policy.

`read --last N` accepts 1–10000 and returns up to N trailing lines from the
latest 4096 retained bytes. It reports `truncated` when earlier bytes/lines
were omitted or the bounded JSON reply required trimming. `snapshot` identifies
screen recovery when exact retained bytes are unavailable. Output is text with
lossy UTF-8 replacement; JSON escapes control characters and human output
prints terminal control characters visibly. Reading never resizes the PTY.

Every operation accepts `--json` and uses the existing version-1 envelope.
The CLI combines bounded local pages into one complete list; if a later page
fails, exit 6 preserves the rows already received. Listings reflect live discovery
rather than a snapshot across concurrent creation/closure.
Data fields are `sessions` (rows with `id`, `name`, `host`), `session` for
creation, `bytes_sent` for send, `text`/`truncated`/`snapshot` for read, and
`session`/`close_requested` for close. Errors retain D303 exit codes and name
the next step. A mistyped session name can suggest a nearby available name.
Generated skills are available with `infraternal skill sessions <verb>`.
`--state` selects an existing private infraternal-agent state folder for local
installations using a non-default path.

The daemon checks kernel peer credentials and live saved-shell ancestry before
running an operation. An environment marker or a matching UID alone grants no
session automation authority. Requests across host or account boundaries
are refused. Remote device credentials and approvals, and MCP, are later
slices. There is no CLI attach operation; interactive use belongs in the app.

### wait, watch and rename (#797)

`wait` needs `--until-idle <duration>` (no output for that long), `--match
<regex>` (the regex appears in the visible text, with escape sequences
removed, within the last 64 KiB), or both; the first to happen ends it.
`--timeout` (default 5m, at most 24h) ends it with exit 1. Durations take
`ms`, `s`, `m` or `h`; a bare number is seconds. Regexes are at most 512 bytes
and compiled with size and nesting limits. `send` returns `from`, the output
cursor before the typed text; `wait --from <cursor>` looks only at output after
it. Data: `reason` (`idle`, `match` or `exited`), `matched`, `from`. A session
that exits counts as idle for `--until-idle` and fails a `--match` wait.

`watch` follows output read-only until the session ends or the command is
interrupted. Human output prints the visible text as it arrives; `--json`
prints one envelope per chunk with `text`, `from`, `gap` (output was dropped
before the agent could send it) and `ended`. Waits, watches and windows requests together are
limited to 32 per infraternal agent; more are refused with exit 5.

`rename <target> <name>` saves a new unique name; data is the session row.

### windows (D493, #797)

`infraternal windows [open|focus|close] <host>:<session>` reaches the person's
last-used device through the server: the infraternal agent checks the caller as
above and sends the request up its link; the server finds the account that
owns the calling session and hands the request to that account's device that
was touched most recently. That device changes its own (end-to-end encrypted)
layout and answers. With no device open, or none answering within 6 s, the
request is queued in the server's memory (16 per account, a later request for
the same session replaces the earlier one) and the command prints "Queued,
will show when you next open infraternal." with `queued: true`. A server
restart forgets queued requests. `open --beside`/`--below` with no value means
beside or below the caller's own window; `--note` (≤280 characters) is shown
with the window's short highlight; `--workspace` names an existing workspace.
A new window never takes the keys; only `focus` does. On a desktop, a window
that lands past the edge of the row does not scroll it: an edge badge points at
the window and its click scrolls it into view, still without the keys. A phone
shows one window per page, so the new window is the next page. A target session made by
`sessions new` is recorded for the caller's account on first use; a session
owned by another account is refused with exit 3.

### tmux subset

`infraternal tmux <command> …` accepts `new-session`, `send-keys`,
`capture-pane`, `list-sessions`, `kill-session` and `split-window`, runs each
as the verbs above on `local`, and prints what tmux would. Other commands, and
every attach, exit 2 with "not supported".
