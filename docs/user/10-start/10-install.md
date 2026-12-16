<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the step-by-step server install guide for a person (owner ruling Q14.2, #1055). Published at /docs/start/install/. -->
# Install the server

Set up an Infraternal server on a Linux x86-64 computer, claim it, and add your first two devices.

## Before you start

You need a Linux x86-64 computer with systemd and an account that can use `sudo`. On Debian or Ubuntu, install the tools the installer and device enrollment need:

```sh
sudo apt-get update && sudo apt-get install curl openssh-client nftables
```

`openssh-client` provides `ssh-keygen`, which checks the release signature. `nftables` provides `nft`, which device enrollment needs for the mesh firewall. If `sudo` is not installed yet, install it as root too.

## 1. Download the release

On the computer that will be your server, run:

```sh
curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh | sh
```

The installer checks the signed release and puts the server program, web app and signatures in `/opt/infraternal`, a folder only root can change. It asks for your administrator password. It then prints the `server init` command to run next; keep it.

## 2. Set up the server

You need a domain name for the server, a TLS certificate for that name, and one public web port, TCP 443. Devices reach the server through that same port.

- **Domain name:** use a name such as `infra.example.org`. Any domain name works, public or private: for example, a name that resolves only at home is fine. An IP address does not work, because passkeys refuse IP addresses and the web views devices serve need names under the server's.
- **Certificate:** the server ends TLS itself. Get a certificate for that name from your own ACME client (a program that gets and renews HTTPS certificates), and pass its certificate chain and private key. Keep both files and their folders where only root can change them. A helper running as root watches them: when a renewal replaces the pair with a matching certificate and key, it copies both into `/var/lib/infraternal/tls/` and reloads the running server. You do not need to restart it.
- **Port 443:** by default, the server listens on `127.0.0.1:7443` (if you pass `--listen`, forward to that address instead). Set up a plain TCP pass-through on port 443 **before** you run `server init`, because `server init` waits for you to open the server's public address in a browser. Do not end TLS at the proxy: the server ends TLS itself, and its certificate and passkeys depend on that. With a local TCP pass-through, the server sees every connection as coming from `127.0.0.1`.

### Forward port 443 with systemd

When port 443 is dedicated to Infraternal, this `systemd` socket and service pair forwards TCP port 443 straight to `127.0.0.1:7443` without decrypting it. Our release VM test sets up the same pair, with the `ListenStream=0.0.0.0:443` line shown here, which listens on IPv4 only. The unit name `infraternal-edge-standin` marks it as your own stand-in unit. To accept IPv6 as well, use `ListenStream=443` instead, which listens on both; we have not tested that form. Keep the product name in lower case out of both files, including comments: `infraternal up` reads unit files for it and would treat the stand-in as part of an install.

```sh
sudo tee /etc/systemd/system/infraternal-edge-standin.socket >/dev/null <<'EOF'
[Unit]
# Do not add the product name in lower case anywhere in this file: device setup reads unit files for it.
Description=Stand-in TCP port 443 pass-through
[Socket]
ListenStream=0.0.0.0:443
[Install]
WantedBy=sockets.target
EOF
```

```sh
sudo tee /etc/systemd/system/infraternal-edge-standin.service >/dev/null <<'EOF'
[Unit]
# Do not add the product name in lower case anywhere in this file: device setup reads unit files for it.
Description=Stand-in TCP port 443 pass-through
[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:7443
DynamicUser=yes
PrivateTmp=yes
EOF
```

Reload `systemd` and start the socket:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now infraternal-edge-standin.socket
```

When the built-in edge ships, remove this stand-in with `sudo systemctl disable --now infraternal-edge-standin.socket` and delete both unit files.

### Share port 443 with nginx (not tested by us)

If port 443 is already shared with other HTTPS sites, route raw TCP by server name (SNI) without decrypting. This nginx `stream` example is not tested by us. Move your existing HTTPS sites in `http {}` to a local port such as `listen 127.0.0.1:8443 ssl;` so nginx does not bind port 443 twice, install the stream module on Debian or Ubuntu with `sudo apt install libnginx-mod-stream`, and put `stream {}` at the top level of `/etc/nginx/nginx.conf` (not inside `http {}`, `conf.d/`, or `sites-enabled/`). After the move, your other HTTPS sites also see every client as `127.0.0.1`, which affects their logs and any address-based `allow`, `deny` or rate limits:

```nginx
stream {
    map $ssl_preread_server_name $backend {
        infra.example.org 127.0.0.1:7443;
        default 127.0.0.1:8443;
    }
    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_pass $backend;
    }
}
```

Replace `infra.example.org` with your server's domain name.

### Run `server init`

Run the `server init` command the installer printed, replacing each placeholder. Add `--dry-run` first if you want to see the plan:

```sh
sudo /opt/infraternal/infraternal server init --system \
  --public-origin https://<domain> \
  --tls-cert <certificate.pem> --tls-key <key.pem> \
  --host-firewall-allow '*,*,tcp,22' \
  --host-firewall-allow '*,*,tcp,443'
```

- `<domain>` is the domain name above, without `https://`.
- `<certificate.pem>` and `<key.pem>` are the full paths to the certificate chain and private key.
- The first firewall rule keeps sshd's port `22` open; change it if sshd listens on another port. Always pass it, even over SSH: `sudo` drops the SSH connection details, so `server init` can't add your SSH session's port on its own, and you pass the rule yourself. Keep this rule for as long as sshd is installed: `server init` still finds sshd's ports itself, and every time it writes the firewall it checks that they stay open and refuses a policy without that rule. At boot, if the saved policy would drop sshd's port, the firewall unit does not enforce it: it leaves the server's firewall open and the unit fails, so you can still reach the server to fix it.
- The second firewall rule opens TCP port 443 in the server's default-drop host firewall (re-running `server init` updates the firewall policy without wiping data).

The server needs one public web port. Devices' infraternal agents join and connect through it, so you open no other port for them, and the devices themselves need no open ports at all. Every server also runs a relay on UDP port 443, which `server init` opens in its own firewall. Devices that cannot reach each other directly pass traffic through it. If UDP 443 is closed, devices reach the relay through the web port instead, more slowly. If your provider or router has its own firewall, open these there too:

- TCP 443, the web port.
- UDP 443, for the relay.
- TCP 22 for SSH. Once the server's own infraternal agent has joined in section 5 and you reach the server's shell through the mesh, you can close TCP 22 in the provider or router firewall. Keep the server's own rule from `server init` either way.

As an optional speed-up, `--remote-listen 0.0.0.0:<port>` adds a direct device port; on a cloud server behind NAT, use `0.0.0.0` rather than the public address, and devices are told to dial your domain with that port. Open that port for TCP and UDP in your provider's firewall too.

Confirm when asked, then `server init` installs and starts the server service. Before it finishes, it sets up the server as a device too and asks you to finish your account first.

From another computer (not the server itself, where local traffic uses loopback and bypasses the firewall), check that port 443 answers with your server's own certificate. Replace `infra.example.org` with your server's domain name:

```sh
curl -sSv -o /dev/null https://infra.example.org/ 2>&1 | grep -E 'subject:|issuer:'
```

The `subject:` and `issuer:` lines should match your server's own certificate rather than a proxy's (if your certificate comes from a private authority, pass `--cacert <ca.pem>`).

## 3. Get the setup code

Open a second terminal on the server and run:

```sh
sudo infraternal server setup-token
```

This prints a one-time setup code that lasts 30 minutes. Running it again replaces the old code.

## 4. Create your account in the browser

Open `https://<domain>` in a browser on your own device. Enter the setup code and follow the setup pages: choose your username and display name, create a passkey (a sign-in key kept on your own device), and save the 24 recovery words somewhere safe and offline. The setup pages count six steps: these four, then the two below.

Setup then goes straight on to **Set up device connections** (step 5 of 6): "Confirm with your passkey so this server can connect to your devices, starting with the computer it runs on." Select **Confirm with passkey** and confirm with the passkey you just made. Until this is done, the server can't add any device, not even its own computer. If you choose **Not now** instead, setup ends there. You can do the step later from the command palette or from Settings → Devices, and if you press Enter in the terminal (section 5 below) before then, `server init` asks you to finish "Set up device connections" in the browser first.

The last page, **Add your server's computer** (step 6 of 6), tells you to go back to the terminal and press Enter, then bring the link it shows back to this page. Keep this page open for section 5 below.

## 5. Approve the server's own device

Return to the terminal running `server init`. It is waiting at:

> When setup asks for this computer, press Enter here.

Press Enter. It shows a one-time join link and QR code. Then:

1. Copy the link from the terminal.
2. In the browser where you are signed in, go back to the **Add your server's computer** page and paste the link into the **Join link** field.
3. Select **Add it**. The next page, **Add** followed by your server's name, asks you to approve it.
4. Select **Approve** and confirm with your passkey.
5. When the page says your server "is a device now", select **Open infraternal**.

`server init` ends with "This computer is now a device of this server; you'll find it in Devices."

Paste the link into the **Add your server's computer** page rather than opening it in a new tab: that page adds the computer as the infraternal agent on your server. If you already opened the link in a new tab, the approval page shows a box, **This is the infraternal agent on your server**. Tick it before you select **Approve**.

## 6. Add a second device

On the second Linux device, install the same tools first on Debian or Ubuntu:

```sh
sudo apt-get update && sudo apt-get install curl openssh-client nftables
```

Then, as your normal user and without `sudo`, run the installer in join mode with your server's address:

```sh
curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2 https://infraternal.com/install.sh | sh -s -- --join https://<domain>
```

The installer checks the signed release, then runs `infraternal up` as you. It asks for `sudo` itself when it needs it. It prints its own one-time join link and QR code. Open that link in your signed-in browser and approve it with your passkey. `infraternal up` then installs and starts the infraternal agent on that device and reports its status.

Macs can join from the next release.

## Remove the server

On the server's device, see what is installed first. This changes nothing:

```sh
infraternal uninstall
```

It lists the server and the infraternal agent it finds, with the command for each. To remove both, run the following. It removes the server's own infraternal agent first, while the server can still confirm it, and then the server:

```sh
sudo infraternal uninstall --all --dry-run
sudo infraternal uninstall --all
```

`--server` removes only the server, and `--agent` only the infraternal agent. The server's data in `/var/lib/infraternal/server`, its releases and its two accounts stay; remove them by hand when you no longer need them. The command-line reference, under "Removing the server", says what goes and what stays.

---

Behind this page: D291, D477, D532, D537, D544, D552, #901, #1053, #1055, #1057, #1073, #1105 and #1126.
