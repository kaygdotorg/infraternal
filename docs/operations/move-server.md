<!-- Runbook for moving a server to another machine with what the product already has (#857). -->
# Moving a server to another machine

This page is for a person or an AI agent moving an infraternal server from one
machine to another. The product has no move command for this, and it does not
need one: you stop the service, copy a few megabytes of state over SSH, install
the same release on the new machine, start it, and point the name at it. Your
passkeys, hosts, mesh and sessions history all come along, because they live in
the state you copy.

Changing the server's **address** is a different job, and the product does it
for you: "Move to a new address" (D478) in the app. If you want both, move the
machine first with this page while keeping the old address, then move the
address in the app. Section 7 explains how.

Worked numbers come from `ssh.kayg.org` on 2026-12-10 (#857).

## 1. Before you start

- **Same address, new machine.** Keep the public address (for example
  `https://ssh.kayg.org`). Passkeys belong to the server's own address
  (D416, owner 2026-12-10: the passkey RP ID is always the server's own
  address), so keeping the address keeps every passkey working with no new
  passkey and no browser handoff.
- **The new machine** runs the same OS family and CPU architecture the release
  supports, has root, reaches the old machine over SSH, and is reachable by your
  reverse proxy (or has its own TLS).
- **Same release on both machines.** Database migrations only go forward. Read
  the version on the old machine (`/var/lib/infraternal/updates/current` points
  at `releases/<version>/`, or check the binary the unit's `ExecStart` names)
  and install exactly that release on the new machine, verified as described in
  [Safe server replacement](replacement.md) (`SHA256SUMS`, its signature and
  `VERSION`). Upgrade after the move, never during it.
- **Find what you have.** On the old machine, read the unit:
  `systemctl cat infraternal` (or your unit's name). Note every flag:
  `--data`, `--remote-ca-dir`, `--public-origin`, `--listen`, `--remote-listen`,
  `--relay-port`, `--behind-proxy`, `--trusted-proxy`, `--tls-*`, the
  `--host-firewall-*` rules and `--web-root`. You will repeat them on the new
  machine with the new machine's own addresses.
- **Plan a short outage.** Writing new data stops while the old service is
  down. With the copy over a LAN or a decent WAN link the outage is a couple
  of minutes, mostly typing and the name change.

## 2. What to copy, and what not to

Everything below lives under the data folder (`--data`, `/var/lib/infraternal`
on a system install, `/var/lib/infraternal/server` when an infraternal agent
shares that base) and the CA folder (`--remote-ca-dir`).

| Item | ssh.kayg.org, bytes | Copy? | Why |
|---|---|---|---|
| `infraternal.sqlite` | 1,236,992 | **yes** | everything: people, passkeys, hosts, rules, sessions, audit, moves |
| `infraternal.sqlite-wal`, `-shm` | 0 after a clean stop (4,597,952 while running) | only if not empty | a clean stop folds the WAL into the database (section 3) |
| `remote-ca/` (or your `--remote-ca-dir`), minus `pending` | 2,449 | **yes** | CA certificate, the server and relay certificates and keys, sealed CA copies. Hosts pin this CA: without it no host reconnects |
| `mesh/` | 4,920 | **yes, except two files** | the server's mesh key and state; peers keep trusting the same key |
| `mesh/.mesh-host-binding` | | **no** | ties the mesh key to the old machine's `/etc/machine-id`; a copy makes start refuse. Start writes a new one |
| `mesh/.mesh-runtime-mirror` | | **no** | rebuilt at start |
| `push-vapid.key` | 138 | **yes** | without it every browser has to subscribe to notifications again |
| `ssh-trust/` | 722 | **yes** | pinned SSH host keys of your machines |
| `roster-keeper/` | absent on ssh.kayg.org | yes, if present | |
| `logs-summary.sqlite`, `mesh/credential-proxy/` | absent | yes, if present | |
| `updates/` | 261,543,058 | optional | old releases and the pre-update database copy. Not needed: you install the release yourself |
| `privilege/`, `restart/`, sockets | | no | working folders, rebuilt at start |
| `agent/`, `state/`, `sessions/`, `bin/`, `host-firewall-agent.json`, `.bootstrap-*` | | **no** | these belong to the old machine's own infraternal agent, not to the server |
| `host-firewall-server.json`, the systemd units | | no | `server init` writes them for the new machine |

Without `updates/`, the whole copy is about **6 MB** on ssh.kayg.org (about
1.3 MB after a clean stop). Copying takes seconds.

Every copied file must end up owned by the service account (root for a system
install), folders mode 0700 and files 0600. The server refuses files that are
open to group or other.

## 3. Secrets: handle them like keys

The state contains private keys (the server's TLS and relay keys, the mesh key,
the push key) and the database. Treat the whole copy as a secret:

- Copy **only over an encrypted channel**, machine to machine with SSH (`ssh`,
  `scp`, `rsync -e ssh` or a `tar` stream through `ssh`). Never a chat, paste
  buffer, shared folder, email or a web upload.
- Never print a key, open it in an editor, or put it in a command argument.
- Do not leave a copy on a third machine. If the stream passes through your
  laptop, pipe it straight through; do not write it to disk there.
- Delete any temporary archive on both machines once the new server runs.

## 4. Steps

Use `OLD` and `NEW` for the two machines' SSH names and adjust paths to the
flags you noted. The examples are for a system install with
`--data /var/lib/infraternal --remote-ca-dir /var/lib/infraternal/remote-ca`.

1. **Install the release on NEW** (same version as OLD, section 1), into a
   folder only root can change, for example `/opt/infraternal/<version>/`. Do
   not run `server init` yet.
2. **Stop OLD and keep it stopped:**
   ```sh
   ssh OLD 'sudo systemctl disable --now infraternal'
   ```
   Disabling matters: two running copies of the same server would hold the same
   mesh key and the same CA, and hosts would flap between them.
3. **Check the stop was clean.** The WAL file should be gone or 0 bytes:
   ```sh
   ssh OLD 'sudo ls -l /var/lib/infraternal/infraternal.sqlite*'
   ```
   If a non-empty `-wal` is left (the service was killed), copy it together with
   the database. Never copy the database without its WAL.
4. **Copy the state, OLD to NEW, over SSH** (run on OLD, or anywhere that can
   reach both; nothing is written in between):
   ```sh
   ssh OLD 'sudo tar -C /var/lib/infraternal -cpf - \
       --exclude=./updates --exclude=./privilege --exclude=./restart \
       --exclude=./agent --exclude=./state --exclude=./sessions --exclude=./bin \
       --exclude=./remote-ca/pending \
       --exclude=./mesh/.mesh-host-binding --exclude=./mesh/.mesh-runtime-mirror \
       --exclude="*.sock" .' \
     | ssh NEW 'sudo install -d -m 0700 /var/lib/infraternal && \
       sudo tar -C /var/lib/infraternal --numeric-owner -xpf -'
   ```
   Then check owners and modes on NEW (`sudo ls -la /var/lib/infraternal`).
   Compare sizes with section 2, and compare `sha256sum` of
   `infraternal.sqlite` on both sides.
5. **Write the service on NEW** with `infraternal server init --system`, from
   the release folder, repeating OLD's flags with NEW's own addresses. Keep
   `--public-origin` exactly as it was. Run it with `--dry-run` first and check
   that it names `/var/lib/infraternal` as the data folder and plans no data
   move. Then run it for real. For ssh.kayg.org moving to VM 3164 that means
   `--listen <NEW's address>:7011`, `--trusted-proxy <the proxy in front of
   NEW>`, and the host firewall rules rewritten for NEW's interfaces.
   `--remote-listen` and the relay: see section 6.
6. **Start NEW and watch it:**
   ```sh
   ssh NEW 'sudo systemctl status infraternal; sudo journalctl -u infraternal -n 50'
   ```
   It must report the passkey domain (the RP ID) it had before (for
   ssh.kayg.org: `ssh.kayg.org`) and no refusal from the mesh state.
7. **Point the name at NEW**: change the reverse proxy route (or DNS) for the
   public address to NEW's `--listen` address. For ssh.kayg.org this is the
   `ssh.kayg.org` route in the ingress, from the old VM to VM 3164.
8. **Check from outside** (section 5). Only then call the move done.

## 5. Checks

- `https://<address>/healthz` answers from NEW (check the proxy's access log or
  stop the route to OLD to be sure).
- Sign in with your existing passkey. It works without a new passkey because the
  address did not change.
- The server starts with its CA locked, as after any cold restart. Unlock it
  from the app as usual.
- Hosts come back: their infraternal agents retry with backoff (up to 30 s
  between tries) and reconnect over the public HTTPS address. The host list
  shows them online within about a minute.
- Mesh: `infraternal mesh peers` on a host shows the server node, relayed or
  direct.
- Notifications: send a test, or wait for the next "session ended".
- Keep OLD stopped and its data untouched until you are sure the new server
  works.

## 6. Things that do not follow on their own

- **The direct leg-B endpoint.** Hosts saved the old `--remote-listen` address
  (for ssh.kayg.org `10.69.69.89:7443`). After the move that address is dead,
  and hosts keep using the HTTPS fallback on the public address, which works.
  To give them a direct path again, re-add the host or reinstall its agent.
- **The relay** runs beside the server on UDP 443 (`--relay-port`). On NEW it
  needs that port reachable from outside; for VM 3164 that is the UDP 443
  forward on compute01 to 10.70.3.164:443.
- **Terminals running on the old machine's own host** end; they ran on OLD.
  The server's own host is now NEW.
- **The test server** on the old VM (`infraternal-test`) is a separate service
  with its own data folder. Leave it alone.

## 7. Moving the address too

Once the server runs on NEW with the old address:

1. Route the new address to NEW as well (for ssh.kayg.org:
   `kayg.my.infraternal.cloud` already reaches VM 3164 on :7011).
2. In the app, open "Move to a new address" and follow it (D478). Both
   addresses now reach the same process, so browsers hand over their sessions,
   old passkeys sign in once through the new address, and each person makes one
   new passkey. The CLI learns the new address while the move is open.
   Hosts' infraternal agents save the new address while the move is open but
   keep using the old one until they restart, so keep the old name routed to
   the server until every host has restarted once (an update or a reboot does
   it) before you end the move.
3. Known gaps of that flow: the iPhone app and the browser extension do not
   learn a new address by themselves yet; re-add the server there. Re-add the
   home-screen app.
4. End the move in the app when the list of who still uses the old address is
   empty, or earlier (D478 M1).

## 8. If something goes wrong

Nothing on OLD changes during the move, so going back is quick:

1. `ssh NEW 'sudo systemctl disable --now infraternal'`
2. Point the name back at OLD.
3. `ssh OLD 'sudo systemctl enable --now infraternal'`

Anything written on NEW in between (a new session, a new passkey) is lost when
you go back. Never run OLD and NEW at the same time.

## 9. Cleaning up

When you are sure: on OLD, remove the server unit (`infraternal uninstall
--system` removes the local install; check its plan first) and delete the
server's data folder and CA folder. Leave any other service on that machine
(for ssh.kayg.org, the test server) in place.
