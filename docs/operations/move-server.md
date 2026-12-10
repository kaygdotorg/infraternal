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

Sizes below are from a small single-owner server with a handful of hosts.

## 1. Before you start

- **Same address, new machine.** Keep the public address (for example
  `https://ssh.example.org`). Each passkey belongs to the passkey domain (the
  RP ID) that the server pinned with its first passkey, and that pin lives in
  the database you copy. Keeping the address keeps every passkey working with
  no new passkey and no browser handoff. OLD logs the pinned domain at every
  start (`passkey domain settled passkey_domain=...`); note it, and check that
  NEW logs the same (section 4, step 6).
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
  `systemctl cat infraternal-server` (the name `server init --system` gives
  it; check `systemctl list-units 'infraternal*'` if yours differs). Note
  every flag: `--data`, `--remote-ca-dir`, `--public-origin`, `--listen`,
  `--remote-listen`, `--relay-port`, `--behind-proxy`, `--trusted-proxy`,
  `--tls-*`, `--passkey-domain`, `--no-relay`, the `--host-firewall-*` rules
  and `--web-root`. You will repeat them on the new machine with the new
  machine's own addresses; keep `--passkey-domain` exactly as it was.
- **Your own TLS files.** If the server terminates TLS itself (`--tls-cert`,
  `--tls-key`), copy both files to NEW the same way as the state (section 3).
  Both must be mode 0600 and owned by the service account: the server refuses
  a certificate file that others can read, even though a certificate is public.
- **Plan a short outage.** Writing new data stops while the old service is
  down. With the copy over a LAN or a decent WAN link the outage is a couple
  of minutes, mostly typing and the name change.

## 2. What to copy, and what not to

Everything below lives under the data folder (`--data`, `/var/lib/infraternal`
on a system install, `/var/lib/infraternal/server` when an infraternal agent
shares that base) and the CA folder (`--remote-ca-dir`).

| Item | Small server, about | Copy? | Why |
|---|---|---|---|
| `infraternal.sqlite` | 1.2 MB | **yes** | everything: people, passkeys, hosts, rules, sessions, audit, moves |
| `infraternal.sqlite-wal`, `-shm` | 0 after a clean stop (a few MB while running) | only if not empty | a clean stop folds the WAL into the database (section 3) |
| `remote-ca/` (or your `--remote-ca-dir`), all of it | 2.5 KB | **yes** | CA certificate, the server and relay certificates and keys, sealed CA copies. Hosts pin this CA: without it no host reconnects. Copy the folder whole: the server starts with an `active/` folder (a CA exists), with an empty `pending` file (no CA yet), or with an empty or absent folder (it writes `pending` itself), and refuses a folder that holds anything else without `active/` or `pending` |
| `mesh/` | 5 KB | **yes, except two files** | the server's mesh key and state; peers keep trusting the same key |
| `mesh/.mesh-host-binding` | | **no** | ties the mesh key to the old machine's `/etc/machine-id`; a copy makes start refuse. Start writes a new one |
| `mesh/.mesh-runtime-mirror` | | **no** | rebuilt at start |
| `push-vapid.key` | 138 B | **yes** | without it every browser has to subscribe to notifications again |
| `ssh-trust/` | 1 KB | **yes** | pinned SSH host keys of your machines |
| `roster-keeper/` | often absent | yes, if present | |
| `logs-summary.sqlite`, `mesh/credential-proxy/` | often absent | yes, if present | |
| `updates/` | 260 MB | optional | old releases and the pre-update database copy. Not needed: you install the release yourself |
| `releases/` | 28 MB per release | no | release copies the updater keeps; rebuilt |
| `privilege/`, `restart/`, sockets | | no | working folders, rebuilt at start |
| `agent/`, `state/`, `sessions/`, `bin/`, `host-firewall-agent.json`, `.bootstrap-*`, `.promotion-transaction` | | **never** | these belong to an infraternal agent on the old machine, not to the server. Any of them except `bin/` in NEW's `/var/lib/infraternal` makes `server init` put the server's data in `/var/lib/infraternal/server` instead, beside the infraternal agent it thinks is there, and the state you copied is ignored |
| `host-firewall-server.json`, the systemd units | | no | `server init` writes them for the new machine |

On a small server the copy is about **6 MB** without `updates/` (about 1.3 MB
after a clean stop). Copying takes seconds.

Every copied file must end up owned by the service account (root for a system
install), folders mode 0700 and files 0600. The server refuses any private file
or folder that another user owns, that has any group or other permission bit
set (anything beyond 0700 or 0600), or that is a symbolic link.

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
   ssh OLD 'sudo systemctl disable --now infraternal-server'
   ```
   Disabling matters: two running copies of the same server would hold the same
   mesh key and the same CA, and hosts would flap between them.
3. **Check the stop was clean.** The WAL file should be gone or 0 bytes:
   ```sh
   ssh OLD "sudo sh -c 'ls -l /var/lib/infraternal/infraternal.sqlite*'"
   ```
   The `sh -c` matters: the folder is readable by root only, so a `*` typed
   outside `sudo` matches nothing and `ls` reports that no file exists.
   If a non-empty `-wal` is left (the service was killed), copy it together with
   the database. Never copy the database without its WAL.
4. **Copy the state, OLD to NEW, over SSH** (run on OLD, or anywhere that can
   reach both; nothing is written in between):
   ```sh
   ssh OLD 'sudo tar -C /var/lib/infraternal -cpf - \
       --exclude=./updates --exclude=./releases --exclude=./privilege \
       --exclude=./restart --exclude=./agent --exclude=./state \
       --exclude=./sessions --exclude=./bin \
       --exclude=./host-firewall-agent.json --exclude=./host-firewall-server.json \
       --exclude="./.bootstrap-*" --exclude=./.promotion-transaction \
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
   that it names `/var/lib/infraternal` as the data folder and plans to write
   only the units, `host-firewall-server.json` and the `/usr/local/bin` link;
   it leaves the copied state as it is. Then run it again without `--dry-run`
   and with `--yes` (it asks for confirmation otherwise, and refuses without a
   terminal). Typically the flags are `--listen <NEW's address>:<port>`,
   `--trusted-proxy <the proxy in front of NEW>`, and the host firewall rules
   rewritten for NEW's interfaces. Keep an explicit rule for SSH, for example
   `--host-firewall-allow eth0,*,tcp,22`: `server init` refuses to install a
   firewall that could cut off your own SSH session.
   `--remote-listen` and the relay: see section 6.
6. **Watch NEW start.** `server init` starts the service itself:
   ```sh
   ssh NEW 'sudo systemctl status infraternal-server; sudo journalctl -u infraternal-server -n 50'
   ```
   It must report the same passkey domain (the RP ID) that OLD logged (see
   section 1) and no refusal from the mesh state.
7. **Point the name at NEW**: change the reverse proxy route (or DNS) for the
   public address to NEW's `--listen` address.
8. **Check from outside** (section 5). Only then call the move done.

## 5. Checks

- `https://<address>/healthz` answers from NEW (check the proxy's access log or
  stop the route to OLD to be sure).
- Sign in with your existing passkey. It works without a new passkey because the
  address did not change.
- The server starts with its CA locked, as after any cold restart. Unlock it
  from the app as usual; it unlocks with the CA copies you moved, so the same
  passkey works.
- Devices signed in with `infraternal sign-in` keep working: their keys live
  in the database you moved.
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
  (for example `10.0.0.5:7443`). After the move that address is dead,
  and hosts keep using the HTTPS fallback on the public address, which works.
  To give them a direct path again, re-add the host or reinstall its infraternal agent.
- **The relay** runs beside the server on UDP 443 (`--relay-port`). On NEW it
  needs that port reachable from outside, for example a UDP 443 forward on
  your router or hypervisor to NEW.
- **Terminals running on the old machine's own host** end; they ran on OLD.
  The server's own host is now NEW.
- **Other servers on OLD** (a second infraternal server for testing, say) are
  separate services with their own data folders. Leave them alone.

## 7. Moving the address too

Once the server runs on NEW with the old address:

1. Route the new address to NEW as well (for example `new.example.org` to
   NEW's `--listen` port).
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

1. `ssh NEW 'sudo systemctl disable --now infraternal-server'`
2. Point the name back at OLD.
3. `ssh OLD 'sudo systemctl enable --now infraternal-server'`

Anything written on NEW in between (a new session, a new passkey) is lost when
you go back. Never run OLD and NEW at the same time.

## 9. Cleaning up

When you are sure, remove the server from OLD by hand. `infraternal
uninstall --system` is not the tool here: it removes a host's infraternal
agent and leaves the server unit alone.

```sh
sudo systemctl disable --now infraternal-server
sudo rm /etc/systemd/system/infraternal-server.service
```

The boot firewall unit and its rules are shared with an infraternal agent on
the same machine. If OLD also runs one (`/var/lib/infraternal/agent` or
`host-firewall-agent.json` exists), leave them. Otherwise remove them too:

```sh
sudo systemctl disable --now infraternal-firewall
sudo rm -f /etc/systemd/system/infraternal-firewall.service \
  /etc/systemd/system/network-pre.target.wants/infraternal-firewall.service \
  /var/lib/infraternal/host-firewall-server.json
```

Then run `sudo systemctl daemon-reload` and delete the server's data folder
and CA folder. Leave any other service on that machine in place.
