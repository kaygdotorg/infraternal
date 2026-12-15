<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: user guide for joining a Linux device or Mac with `infraternal up` (passkey approval, installed files and services, Linux firewall unit). Published at /docs/hosts/joining/. -->
# Joining a device

Run `infraternal up` on a Linux device or Mac to add it to your server with a single passkey approval in your browser.

> [!NOTE] What works today
> **Works:** joining Linux devices (systemd) and Macs (user mode by default, or `--system` root mode) with `infraternal up`.
> **Planned:** joining Windows devices as a Windows service.

## Running `infraternal up`

On a Linux device, download the binary for its architecture, make it executable, and run it as your account with your server's HTTPS origin (with no path, query or fragment). It asks for `sudo` once:

```sh
arch=$(uname -m)
case "$arch" in
  x86_64) file=infraternal-x86_64-musl ;;
  aarch64|arm64) file=infraternal-aarch64-musl ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
version=$(curl -fsSL https://infraternal.com/releases/channels/stable.json | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
curl -fsSL "https://infraternal.com/releases/$version/$file" -o infraternal
chmod +x infraternal
./infraternal up 'https://infra.example.org'
```

On a Mac, run `infraternal up https://infra.example.org` as your regular macOS account, without `sudo`; see [What gets installed on macOS](#what-gets-installed-on-macos).

The command requests a one-time approval from the server and prints:

- an **approval link** to open in a browser where you are signed in;
- a short **one-time code** and the **host key** fingerprint so you can verify you are approving the right device;
- a **QR code** you can scan with your phone.

Open the link and confirm with a fresh passkey tap before the code expires (10 minutes, one use). Once approved, `infraternal up` enrolls the device over HTTPS, installs and starts the infraternal agent, and reports its status.

> [!TIP] Existing installations
> `infraternal up` is for fresh devices. It checks for existing infraternal files and services before requesting an approval, so a conflict never wastes a passkey tap. If an installation is interrupted, the next run rolls back only the paths created by the unfinished attempt.

## What gets installed on Linux

On Linux, `infraternal up` requires `systemd` (with `systemctl` at a root-owned system path) and asks for `sudo` once. It installs:

| Path | Purpose |
|---|---|
| `/var/lib/infraternal/bin/infraternal` | The binary run by the system service. |
| `/usr/local/bin/infraternal` | A symlink to the installed binary so `infraternal` is on your `PATH`. |
| `/var/lib/infraternal/agent` | The device's enrollment data and host certificate. |
| `/etc/systemd/system/infraternal-agent.service` | The enabled systemd service that runs the infraternal agent. |
| `/etc/systemd/system/infraternal-firewall.service` | The boot firewall unit described below. |

### The firewall unit on Linux

`infraternal up` installs and enables `infraternal-firewall.service` for `network-pre.target`, so it runs before networking comes up at boot. It loads Infraternal's own nftables table (`inet infraternal_host`) from `/var/lib/infraternal/host-firewall-agent.json`.

- **Mesh-only mode (default for joined devices):** on a device without a server role, `inet infraternal_host` uses `policy accept`. It explicitly admits traffic arriving on `infraternal0` and the mesh UDP port (default 10254), and blocks nothing else, so joining a device cannot lock you out of SSH or existing services.
- **Other firewalls stay untouched:** Infraternal manages only tables named `infraternal_*` and never modifies your existing nftables or iptables tables. Note that an accept rule in `inet infraternal_host` does not override a drop rule in another table's base chain; see [New connections arriving through the tunnel](/docs/mesh/networking/#new-connections-arriving-through-the-tunnel) if your device has its own drop-by-default input chain.
- **Optional administrator allow rules:** you can pass `--host-firewall-allow INTERFACE,SOURCE,tcp|udp,PORT` (repeatable, `*` for any). `infraternal up` also records your current SSH port automatically. These saved rules only take effect if a server policy (which uses a default-drop input chain) is later installed on the same device.

## What gets installed on macOS

### User mode (default)

On a Mac, `infraternal up https://infra.example.org` joins in **user mode** by default. Run it as your regular macOS user, without `sudo`:

1. It asks for your administrator password **once**, before showing the approval code, to install a small on-demand mesh helper (`kayg.infraternal.mesh-helper`). The helper runs only when the infraternal agent needs a privileged mesh action (creating the tunnel interface, adding routes, or writing `/etc/resolver` files) and then exits.
2. After you approve the device with your passkey, it installs everything under your home Library:
   - `~/Library/Application Support/infraternal/bin/infraternal` — the binary (`up` prints the `PATH` line to add);
   - `~/Library/Application Support/infraternal/agent` — the enrollment data;
   - `~/Library/Application Support/infraternal/state` — mesh state and key;
   - `~/Library/Logs/infraternal/agent.log` — the infraternal agent's log;
   - `~/Library/LaunchAgents/kayg.infraternal.agent.plist` — the `LaunchAgent` that runs the infraternal agent in your login session.

Only one user account per Mac can use user mode, and user mode cannot be installed alongside root mode.

### Root mode (`--system`)

For a headless Mac that must stay on the mesh before anyone logs in, pass `--system`:

```sh
infraternal up --system https://infra.example.org
```

Root mode asks for `sudo` once and installs a system `LaunchDaemon` instead of a per-user `LaunchAgent`.

A Mac in root mode stays on the mesh, but infraternal opens no shells on it: a root infraternal agent opens logins only where systemd can prove that a revoked login is gone, and macOS has no systemd. To open shells on a Mac, use user mode. The web install wizard always joins a Mac in user mode.

Without `sudo`, `infraternal status` shows the root-mode service as running but can't read its details. Run `sudo infraternal status` to see them.

## Approving a phone or tablet

> [!NOTE] What works today
> **Works:** test builds of the iPhone app join the mesh after the owner approves them.
> **Planned:** the same match words in `infraternal up` on a Linux device and on a Mac; approval by administrators.

A phone or tablet that asks to join shows three **match words**. Approve it in any of these ways, signed in as the server's owner:

- tap **Approve on this device** if your passkey is on it;
- send it with **Share approval link**, or scan its **QR code**, and open the link on a device that has your passkey;
- open its line in your **Inbox** on the web and choose **Review**.

The approval page shows the device's name, its type, the account it joins and the match words. Approve only if the device shows the same words, then confirm with your passkey. A request lasts 10 minutes and can be approved once. A link without your passkey approves nothing. The server records every approval with who approved it, how the request was reached and which passkey signed it.

After the approval the phone keeps its join, also across restarts. **Disconnect** and **Connect** turn the VPN off and on without a new approval. **Forget this device** erases the phone's key; joining again adds a new device, so remove the old one on the web. The phone says **Connected** only when another device has answered recently; otherwise it shows **Signed in · no peer path yet** and lists the address and last handshake of each device. The phone's certificate lasts 7 days. After that, join again.

## Giving a device full access

A device added without root runs its infraternal agent as your user. To move it to the system service, open **Console**, choose **Allow full access** under the device (or search for "Allow full access on" and its name), and confirm.

The device decides what it asks for: your own password when you may use `sudo` or `doas` there, or the root password when you may not. With passwordless `sudo` you only confirm. Either way you also confirm with your passkey. The password is sealed in your browser to a one-use key of that device's infraternal agent; the server only passes on bytes it can't read, and nothing stores or logs it.

- Close the open terminals on the device first; the upgrade refuses while any are open.
- After two wrong passwords the device waits before the next try, so its account is never locked.
- If the install fails halfway, the device is put back as it was.
- A Mac keeps its user-mode infraternal agent; see [What gets installed on macOS](#what-gets-installed-on-macos).

## Uninstall from this device

```sh
infraternal uninstall
```

Review the service, files, and mesh settings the command lists. Type `Remove`
to uninstall, or press Enter to keep the installation. Run as the person who
installed it in user mode. Use `--system` to select the system installation.
Removing a system installation may ask for your administrator password.

Use `--keep-state` to save a private copy of the enrollment outside the old
installation directory. A new `infraternal up` asks for fresh enrollment.
Use `--json` to read the plan as JSON, or `--json --yes` to confirm in a script.
Scripts running as a regular user must pass `--system` to select a system install.
If removal is interrupted, rerun the same command. If its PATH entry or installed
binary is already gone, use an up-to-date downloaded binary. Run it with
administrator access for a system installation.

Uninstall asks the server to remove the device and waits up to 30 seconds for
the server to confirm it. If the server cannot confirm it, the command says so.
Open the command palette in the web app. For a device listed as removal pending,
choose **Forget**. For a device still listed as offline, choose **Remove device**,
then **Forget**.

---

Behind this page: D203 C2, D311, D384, D386, D395, #146, #263, #338, #483 and #580.
