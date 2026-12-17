<!-- Documents root-only in-memory server replacement, cold compatibility and rollback [168][184][217][224], #154. -->
# Updating a server

Updates and rollbacks use `infraternal server restart`. A root system server can
retain an unlocked CA across an eligible replacement. A non-root server still
replaces its executable, but always restarts cold and reports `CA locked` in its
reply. Stop/start, crash and reboot also start locked until an administrator
unlocks the CA with a passkey. Public trust still permits host verification and
reconnection while locked.

Warm handoff requires the versioned infraternal ELF capability note in the target,
a root-owned executable without group/world write or set-ID, and root ownership
without group/world write on **every** parent directory. Symlinks and `..` path
components are refused. The receiver opens the target once and execs that same
descriptor, preserving the validated inode across a pathname replacement.
The checked image descriptor is kept above the standard descriptors so a
closed stdin cannot cause redirection to overwrite it. Cold stdin stays open
through exec, including when opening `/dev/null` reused fd 0.
The note proves protocol compatibility; it does not authenticate a release.
D184/D224 release-signature verification is deliberately deferred at the opened-fd
hook. The development signing policy uses `release/allowed_signers`, SSHSIG
namespace `infraternal-release`; verify the staged release externally until that
hook is implemented.

Both releases must implement handoff for a warm replacement. The first transition
from a release without restart support is cold. Rolling back to an executable
without the capability note passes `/dev/null` as stdin and starts cold-locked.
An already locked source remains locked: restart never creates an issuer or
bypasses administrator authorization.

Use the running service account for these commands (root for a system service).
Keep the previous executable and configuration until the new release passes its
checks. Never place signing keys in files, command arguments or environment
variables.

1. Verify the release signature according to the release procedure. Stage a
   regular executable on the same filesystem, retaining the old inode for
   rollback. For example, keep the old image at
   `/var/lib/infraternal/bin/infraternal.previous` and stage the candidate at
   `/var/lib/infraternal/bin/infraternal.next`. For warm deployment, root must own
   both the candidate and every parent directory, with no group/world write.
   A user-mode install may use its service-owned private directory, but replaces
   cold. Do not modify an executable inode in place.
2. Ask the running server to exec the candidate, using its existing data root:

   ```sh
   /var/lib/infraternal/bin/infraternal.previous server \
     --data /var/lib/infraternal restart \
     --binary /var/lib/infraternal/bin/infraternal.next
   ```

   The acknowledgement reports a warm handoff or a cold replacement. It confirms
   intent; the service retains its PID, startup flags and configuration.
3. Poll `/healthz` through the normal HTTPS/reverse-proxy route with a deployment
   deadline, for example 30 seconds. Check the release version, remote host
   reconnection and a resumed terminal. Check `/remote/ca/status` from an
   administrator session: an intended warm deployment must report `locked: false`.
   Health alone does not establish a successful CA handoff.
4. If the successor is serving but checks fail, use its restart command with
   `--binary /var/lib/infraternal/bin/infraternal.previous`. The same eligibility
   checks govern rollback. If it has crashed, recover with the retained image and
   unlock the cold CA with an administrator passkey. Never extract a seed from
   disk or include one in a restart request.
5. After checks pass, update the unit's `ExecStart` path to the accepted release
   and run `systemctl daemon-reload`, so later cold boots use it. Retain the
   previous release for the rollback window.

For systemd, generated per-user and root installations with the remote
feature include the lines below. The system server on its own account has a
different unit; see [below](#the-system-server-on-its-own-account-d436).

```ini
[Service]
ExecReload=/bin/kill -HUP $MAINPID
KillMode=process
Delegate=yes
```

`systemctl reload infraternal-server` reopens the current install path and uses
the same handoff policy. If the running inode was renamed over and appears as
`(deleted)`, reload reopens the configured invocation path. Use `--binary` to
select a separately staged path. `systemctl restart` is a cold stop/start. Keep
`KillMode=process` so session shims survive replacement. `Delegate=yes` lets the
infraternal agent run each Traefik process in its own cgroup under the unit, so
stopping the proxy also stops anything it forked (#281, D336). Without it the
proxy falls back to process-level reaping, and `infraternal mesh status` says so.

An invalid restart target, failed reply or failed reload request is logged and
leaves the live server running. Requests record kernel peer PID/UID, target and
outcome without private transfer data. SIGHUP has no socket peer credentials;
it is identified as a signal request. Early reloads are queued across exec and
startup. If the restart endpoint cannot start, the server logs that failure and
continues serving without it.

The old process queues one frame of at most 2090 bytes into an anonymous socket
and closes the writer. Runtime shutdown is bounded to four seconds; owned child
cleanup escalates from SIGTERM to SIGKILL after two seconds and bounds reaping
at three seconds. The same opened executable descriptor is then execed. Exec
removes the old address space before import; no signer or courier remains awaiting
an acknowledgement.

The successor disables dumpability as its first main action, checks the anonymous
channel's preserved PID and UID, and consumes/detaches stdin before loading cold
configuration. Installation requires the exact retained issuer. Invalid imports
stay locked; stdin becomes `/dev/null`, or is closed if descriptor cleanup fails.
Child launch paths explicitly detach stdin, including the embedded infraternal
agent. The short-lived SSH prompt helper retains the existing proc-based peer
authentication policy; it never receives the CA transfer descriptor.

Dedicated seed, transport and receive mappings require `mlock` and
`MADV_DONTDUMP`; protection failure makes handoff cold. On a 4 KiB page host,
serialization peaks at two pages (8 KiB) per server, independently of host/PTY
count; receiving uses one page. Full mappings are cleared before release.
OpenSSL still owns the persistent signing key and briefly returns an allocator
copy during export, which is immediately zeroized. Kernel socket buffers carry
the bounded transfer frame and cannot be zeroized or excluded with userspace
mapping advice. These protections do not remove those residual copies.

A replacement now requires the release's signed `SHA256SUMS`, `SHA256SUMS.sig`
and `VERSION` beside its executable. The immutable verified image is probed before shutdown;
late exec refusal recovers the retained current image with an independent CA
handoff. See [safe replacement](replacement.md) for admission, recovery and
platform qualifications. A successful exec with an invalid handoff still serves
cold-locked; check administrator CA status after every replacement.

## The system server on its own account (D436)

On Linux, `sudo infraternal server init --system` runs the server as its own
account, `infraternal-server`, with no root and no capabilities. The web app's
files are served by a second account, `infraternal-web`. Root keeps a few small
jobs: it binds the ports, installs verified releases and copies the HTTPS
files. Everything on this page above, about `server restart --binary` and
editing `ExecStart`, applies to per-user servers only.

Give the server's HTTPS web address with `--public-origin`. Any domain name works, public or private (such as `https://ssh.home.example.org`), with an optional port. IP addresses are refused because browsers refuse passkeys on an IP address.

```sh
sudo infraternal server init --system --public-origin https://ssh.home.example.org
```

The public origin is the HTTPS address people open in their browser and that
devices join. With it, once the server is installed, `server init` also sets
up the server's own computer as a device (D512): it shows that computer's join
link and QR code on the terminal and waits. Read the setup token with
`sudo infraternal server setup-token` in a second terminal, sign up at the
address in your browser, then open the link and approve the computer. It then
appears in Devices like any other device.

If you run `server init` interactively on a terminal without `--public-origin`,
it prompts for the address and re-asks on an invalid answer (`--json`,
`--dry-run`, and `--yes` never prompt). In a non-interactive run (or with
`--yes`) without `--public-origin`, the server still installs and
`server init` still exits successfully, but the server's own computer is not
set up as a device. `server init` says so at the end ("This computer was not
set up as a device: the server has no public address.") and prints a line
naming `--public-origin`. To add it later, run
`sudo infraternal up <address>` in a terminal on that computer.

`server init --system` installs the server fresh. It does not convert a server
that ran as root: if `/var/lib/infraternal/server` holds such a server's data,
it refuses until the folder is moved aside.

### Accounts

| Account | Runs | Can write |
|---|---|---|
| `infraternal-server` | the server and its own infraternal agent | `/var/lib/infraternal/server` only |
| `infraternal-web` | the app file server (`infraternal __web-files`) | nothing |
| root | the socket units, the release helper, the HTTPS copy | as needed |

`server init` creates the two accounts with IDs from 60514 to 60999, the same
range as `infraternal-proxy`, and refuses an ID another account already uses.

### Folders and modes

| Path | Owner and mode | What it holds |
|---|---|---|
| `/var/lib/infraternal` | root, 0711 | Nothing of its own. The accounts can pass through to their folders but cannot list it. The infraternal agent's installer (`infraternal up`) expects exactly 0711 when the two share this folder, so `server init` only adds the pass-through bits and never removes any. |
| `server/` | `infraternal-server`, 0700 | The database, keys, CA (`server/ca`), sessions and update state. The server's only writable folder. |
| `releases/` | root, 0755 | One folder per installed release (`<version>/`, folders 0755 and files 0644, with `web/` unpacked by root), the `current` link, `installed.json` (root 0644: current, previous, trial and channel), `result.json` (root 0644) and `.lock` (root 0600). |
| `tls/` | root:`infraternal-server`, 0750 | Copies of the HTTPS certificate and key, owned by `infraternal-server`, mode 0400. |
| `server-install.json` | root, 0600 | What `server init` made: the unit files it wrote, whether it set up the server's firewall role, and whether it published the `infraternal` command. Only `uninstall --server` reads it (#1064, #1126). |

### Units

| Unit | Runs as | What it does |
|---|---|---|
| `infraternal-server.service` | `infraternal-server` | the server, on the sockets below |
| `infraternal-server-https.socket` | systemd | binds `--listen` |
| `infraternal-server-remote-tcp.socket`, `-remote-udp.socket` | systemd | bind the optional `--remote-listen`, only when it is set |
| `infraternal-server-relay-udp.socket` | systemd | binds the relay's UDP port, only while the relay is on |
| `infraternal-web.service` | `infraternal-web` | the app file server |
| `infraternal-web.socket`, `infraternal-web-reload.socket` | systemd | its local socket for the server's group, and root's reload socket |
| `infraternal-release-install.path` and `.service` | root | installs a release when the server asks |
| `infraternal-server-tls.path` and `.service` | root | copies the HTTPS files when they change |

Every file starts with a line saying `server init` wrote it. A re-run only
replaces or removes files with that line. The server unit adds this hardening:
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, the kernel and clock protections, `RestrictSUIDSGID`,
`RestrictNamespaces`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
AF_NETLINK`, empty `CapabilityBoundingSet=` and `AmbientCapabilities=`,
`UMask=0077`, `LimitCORE=0` and `LimitMEMLOCK=8M`. It has no `Delegate=`.
Netlink is allowed so the server's own infraternal agent can watch network
changes. Without capabilities it can only read links and addresses.

### Required flags and listen address

A working system install passes the server's public origin, its TLS certificate
and key, and explicit SSH and port 443 firewall rules:

```sh
sudo infraternal server init --system \
  --public-origin https://<name> \
  --tls-cert <cert> --tls-key <key> \
  --host-firewall-allow '*,*,tcp,22' \
  --host-firewall-allow '*,*,tcp,443'
```

- **Listen address (`--listen`):** defaults to `127.0.0.1:7443` (loopback only).
  Set up a TCP port 443 pass-through in front of it before you run `server init`;
  see [Install the server](../user/10-start/10-install.md#2-set-up-the-server).
- **HTTPS (`--tls-cert` and `--tls-key`):** the server ends TLS itself on
  `127.0.0.1:7443`, behind the TCP pass-through on port 443. Without the
  certificate and key, `server init` exits 0 and the service restarts in a loop
  with `invalid server configuration`.
- **Public origin (`--public-origin`):** required for the server's own computer
  to be set up as a device; without it, that step is skipped.
- **Devices use the web port (Q15, #1053):** devices, including the server's
  own computer, join and connect through the public origin, so no other TCP
  port is needed. `--remote-listen <address>:<port>` is an optional direct
  device port. Behind cloud NAT use `--remote-listen 0.0.0.0:<port>`; devices
  are then told the public origin's host with that port. `server init` opens a
  `--remote-listen` port for TCP and UDP in its own host firewall.
- **Relay:** every server runs a relay on UDP port 443 unless you pass
  `--no-relay`, and `server init` opens it in its own host firewall. If UDP 443
  is closed outside the server, devices reach the relay through the web port
  instead, more slowly. With `--no-relay`, devices that can't reach each other
  directly, such as two devices behind hard NAT, have no mesh path between them
  (D402); terminals through the server still work.
- **SSH firewall rule (`--host-firewall-allow`):** always pass
  `--host-firewall-allow '*,*,tcp,22'` (or your `sshd` port) on a system
  install, even over SSH, because `sudo` with `env_reset` drops `SSH_CONNECTION`
  (#1057).

**Not for this release (D537).** `--behind-proxy` with `--trusted-proxy` (a
proxy in front ends TLS) and a `--listen` address outside loopback are not
install shapes for this release: every service ends its own TLS, and the server
never binds port 443 itself.

### Ports come from systemd

systemd binds `--listen` (default `127.0.0.1:7443`), the optional
`--remote-listen` and the relay's UDP port (`0.0.0.0:443` unless `--relay-port`
says otherwise), and hands the open sockets to the server. So the server never
needs root, even for the relay on UDP 443. It never binds TCP 443: the TCP 443
pass-through in front of `127.0.0.1:7443` does (D537). Connections through that
local pass-through reach the server from `127.0.0.1`, so per-address rate limits
see one address for them; the optional `--remote-listen` socket sees each
device's real address. Each socket uses `FreeBind=yes`, so an address the
device does not have yet at boot is still bound. The server checks that each
socket it receives is the address its flags name. When a socket is missing or
wrong, the server refuses to start rather than bind something else.

`systemctl reload infraternal-server` and the update switch are warm restarts:
the new process gets the same sockets, so no connection attempt is refused
during the switch and the CA stays unlocked. `systemctl restart` is a cold
start, and the CA then needs a passkey unlock.

### The relay socket

Unless the server has `--no-relay`, `server init` writes
`infraternal-server-relay-udp.socket`. It listens on `0.0.0.0:<relay port>`
(443 unless `--relay-port` says otherwise). The server passes it to its own
infraternal agent, which runs the relay. When the port is taken, the server
still starts, the relay stays off, and the log says why. Running `server init`
again with `--no-relay` removes the unit, so systemd lets go of the port. A
new `--relay-port` rewrites the unit and restarts the server, which then needs
a passkey unlock.

### The HTTPS certificate and key

The server cannot read files that only root can read, such as an ACME client's
`live/` links. `infraternal-server-tls.path` watches the certificate and key
named by `--tls-cert` and `--tls-key`. When one changes, a root job copies both
into `/var/lib/infraternal/tls/` and asks the running server to reload. A
renewal needs no restart and the CA stays unlocked. The copy:

- follows links only through folders that root owns and no one else can write,
  so keep the originals in such folders;
- copies at most 8 KiB per file, the same limit the server reads with;
- copies only a matching pair: while a renewal has replaced just one of the two
  files, nothing changes until the second one lands;
- asks a stopped server for nothing. It reads the new files when it starts.

### Updates

The server cannot change the program it runs. It downloads a release into
`server/updates/` and asks root's helper to install it. The helper checks the
release signature and every file, requires a newer version on the device's
channel, unpacks it into `releases/<version>/` and records it as the trial.
The server then switches to it warm. If the new version fails its checks, the
server goes back to the old one by itself, as before. When it passes, the
helper makes it `current` and updates `/usr/local/bin/infraternal`.

Going back after an update was accepted, and changing the release channel, are
root-only commands: `sudo infraternal server update rollback` and
`sudo infraternal server channel <stable|edge>`. Asked from the web app or the
API, the server refuses and names that command. A server that someone has broken into therefore
cannot move itself to an older release with known bugs, or to another channel.
See the [command line reference](../CLI.md#the-system-server-on-its-own-account-d436).

A development or unsigned build (no `SHA256SUMS` beside the program) gets no
helper: init says "This build isn't signed, so automatic updates stay off." and
carries on. A signed release that fails any check (a damaged download, a bad
`SHA256SUMS.csig`, a file someone other than root can change) stops
`server init --system` before it changes anything, and names what failed.

### A root server on the system folder

`server init --system` installs the unprivileged server fresh only. When
`/var/lib/infraternal/server` already holds the data of a server that ran as
root, it refuses and changes nothing: move that folder aside, then run it
again. Root's data is never handed over to `infraternal-server`.

A root server on `/var/lib/infraternal` refuses to start while the
machine-wide infraternal agent is installed, enabled, running, or has its
folder there, because the two must never run side by side as root (#901). It
exits with status 3, and every root server unit `server init` writes has
`RestartPreventExitStatus=3`, so systemd does not retry it in a loop. The reason is in `journalctl -u infraternal-server`.

### The proxy on the server's device

The server's own infraternal agent runs as `infraternal-server`, which owns
the server's database, and its unit has no cgroup delegation. It therefore
starts no proxy (Traefik) process: a published service on the server's device
reports "Install the infraternal agent on this device, or add another
device." The machine-wide infraternal agent runs the proxy as before, as its
own `infraternal-proxy` account.

## Rolling back across a database migration

A release refuses to start on a database that a newer release migrated: its
migrator does not know the newer versions and stops with `VersionMissing(N)`.
A rollback within the deploy itself is safe: the production deploy script
copies `/var/lib/infraternal` after stopping the server and, when the 20 s
health check fails, restores that copy together with the previous binary.

A deliberate rewind later (`ALLOW_REWIND=1` to an older SHA after a bug shows
up in production) is different. Its copy is taken after the newer migrations
ran, so the old binary fails its health check and the script puts the new
binary back. Restoring an older backup by hand loses every change since it was
taken. When the newer migrations are additive (new columns or tables only, as
`0026_mesh_node_name_source` and `0027_mesh_node_name_claim` of #236 are), set
their bookkeeping rows aside instead. With the server stopped and a fresh copy
of `infraternal.sqlite` taken, before the rewind:

```sql
BEGIN;
CREATE TABLE rewind_migrations AS SELECT * FROM _sqlx_migrations WHERE version > 25;
CREATE TABLE rewind_mesh_names AS
    SELECT id,name,(SELECT revision FROM mesh_state WHERE singleton=1) AS revision
    FROM mesh_nodes;
DELETE FROM _sqlx_migrations WHERE version > 25;
COMMIT;
```

Replace `25` with the newest version the older release ships. The older release
ignores the extra columns. New rows take their defaults (for 0026, a name
counts as chosen by a person), but renaming an existing row changes only `name`:
its newer automatic provenance stays untouched. Keep `rewind_mesh_names` for
the whole rewind. Before rolling forward again, with the server stopped, mark
names changed since that snapshot, or explicitly renamed in the audit log during
the rewind, as chosen by a person and clear their old automatic claim. The audit
check also preserves a person choosing the same spelling or changing back to it.
Unchanged automatic names retain their provenance, so ordinary record and
hostname updates still work. Then put the migration rows back so
the migrator does not try to add the columns a second time:

```sql
BEGIN;
UPDATE mesh_nodes SET name_source='hand',name_claim=NULL
WHERE id IN (
    SELECT previous.id FROM rewind_mesh_names AS previous
    JOIN mesh_nodes AS current ON current.id=previous.id
    WHERE previous.name<>current.name
    UNION
    SELECT CAST(resource AS INTEGER) FROM mesh_audit
    WHERE action='mesh.node.rename'
        AND revision>(SELECT revision FROM rewind_mesh_names LIMIT 1)
);
DROP TABLE rewind_mesh_names;
INSERT INTO _sqlx_migrations SELECT * FROM rewind_migrations;
DROP TABLE rewind_migrations;
COMMIT;
```

A migration that rewrites or drops data cannot be rewound this way; its pull
request must say so and name the backup to restore.

## Restoring an older Mesh authority

Each server process creates a fresh Mesh authority UUID. Before publishing a
snapshot, it commits that UUID to `mesh_state`; if the write fails, it sends no
snapshot. After restoring any database backup, start the server normally. Its
new process UUID makes enrolled nodes fence the previous peer set before they
apply the restored snapshot, even when the backup was taken after the epoch
column was added.

A database restore also restores the Mesh membership from the time of that
backup. It can therefore re-authorize a node that was removed afterwards. The
new authority epoch retires peers left on enrolled nodes, but it cannot infer
removals that are absent from the restored database. Before allowing infraternal
agents to reconnect, compare the restored Mesh inventory with removals made
since the backup and remove those nodes again. Keep agent connectivity blocked
until that reconciliation is complete. For nodes whose card says `needs an update` (their infraternal agent predates epoch support),
do not assume the old local peer set was replaced; upgrade them to epoch support
or keep their mesh traffic blocked until their local Mesh state is reset and
they are re-enrolled.

Nodes keep their last-known rules while the server is unreachable (D166). When a
restarted server reconnects, nodes briefly reapply the full snapshot under the
new authority. No manual SQL reset is needed.

Migration `0029_remote_host_hostname` (#236) adds the retained hostname column
and replaces existing UUID-shaped Mesh placeholders with audited unnamed
labels. A deliberate rewind across it restores the pre-migration database
backup; do not remove its bookkeeping row and run the older binary against the
rewritten names. The deploy script's automatic health-check rollback already
restores the database copy it took before migration.

## The server's Mesh identity and its host

The server's own Mesh node keeps its private key in the data directory, under
`mesh/` (#489). Each start also copies it to `/run/infraternal`, so a previous
build started during a rollback finds the same identity (D295).

The identity is tied to its host (D392). Next to the key, `mesh/.mesh-host-binding`
holds a hash of `/etc/machine-id`, never the ID itself. If the data directory is
copied or restored onto another machine, the server refuses to start and logs
two recovery commands:

- The server moved for good and the old machine's server is stopped: remove
  `mesh/.mesh-host-binding` to keep the identity. The next start binds it to the
  new machine.
- The directory is a copy: remove `mesh/` to give the copy its own identity.
  Its peers then learn a new key.

A host without a persistent machine ID records no binding. That covers a
missing or empty `/etc/machine-id`, the value `uninitialized`, a malformed ID,
and a transient ID that systemd mounts over the file at every boot on a
read-only root. Such a host starts with a warning, so a reboot that changes the
ID never refuses start. It does refuse an identity that was already bound to a
machine, because it cannot tell the original from a copy. The fix is to make
the machine ID persistent (`systemd-machine-id-setup`, with `--commit` for a
transient ID), or, when no other machine runs that identity, to remove
`mesh/.mesh-host-binding`.

**Limit:** the check compares machine IDs. A virtual machine cloned together
with its `/etc/machine-id` looks like the same host and is not detected. Give
every clone a new machine ID (empty `/etc/machine-id` in the template, or run
`systemd-machine-id-setup` on the clone) before its server starts.
