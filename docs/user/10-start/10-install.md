<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the step-by-step server install guide for a person (owner ruling Q14.2, #1055). Published at /docs/start/install/. -->
# Install the server

Set up an Infraternal server on a Linux x86-64 computer, claim it, and add your first two devices.

## Before you start

You need a Linux x86-64 computer with systemd and an account that can use `sudo`. On Debian or Ubuntu, install the tools the installer and device enrollment need:

```sh
sudo apt-get install curl openssh-client nftables
```

`openssh-client` provides `ssh-keygen`, which checks the release signature. `nftables` provides `nft`, which device enrollment needs for the mesh firewall. If `sudo` is not installed yet, install it as root too.

## 1. Download the release

On the computer that will be your server, run:

```sh
curl -fsSL https://infraternal.com/install.sh | sh
```

The installer checks the signed release and puts the server program, web app and signatures in `/opt/infraternal`, a folder only root can change. It asks for your administrator password. It then prints the `server init` command to run next; keep it.

## 2. Set up the server

You need a domain name for the server, a TLS certificate for that name, and a place for other devices to reach it.

- **Domain name:** use a name such as `infra.example.org`. Any domain name works, public or private: for example, a name that resolves only at home is fine. An IP address does not work, because passkeys refuse IP addresses and the web views devices serve need names under the server's.
- **Certificate:** the server ends TLS itself. Get a certificate for that name from your own ACME client (a program that gets and renews HTTPS certificates), and pass its certificate chain and private key. Keep both files and their folders where only root can change them. A helper running as root watches them: when a renewal replaces the pair with a matching certificate and key, it copies both into `/var/lib/infraternal/tls/` and reloads the running server. You do not need to restart it.
- **Port 443:** the server listens on `127.0.0.1:7443` by default. Until the built-in edge exists, a reverse proxy (a program in front that routes connections to services) must pass TCP port 443 through to `127.0.0.1:7443` by name, without decrypting. The name it routes by is the server name the browser sends first (SNI). This is one example with nginx's `stream` module, not a requirement to use it:

```nginx
stream {
    map $ssl_preread_server_name $infraternal {
        infra.example.org 127.0.0.1:7443;
    }
    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_pass $infraternal;
    }
}
```

Run the `server init` command the installer printed, replacing each placeholder. Add `--dry-run` first if you want to see the plan:

```sh
sudo /opt/infraternal/infraternal server init --system \
  --public-origin https://<domain> \
  --tls-cert <certificate.pem> --tls-key <key.pem> \
  --remote-listen <address>:<port> \
  --host-firewall-allow '*,*,tcp,22' \
  --host-firewall-allow '*,*,tcp,443'
```

- `<domain>` is the domain name above, without `https://`.
- `<certificate.pem>` and `<key.pem>` are the full paths to the certificate chain and private key.
- `<address>:<port>` is an address and port other devices can reach the server on, such as `192.0.2.10:7444`. `server init` opens that port in the firewall, and devices use it to join and connect.
- The first firewall rule keeps sshd's port `22` open; change it if sshd listens on another port. Always pass it, even over SSH: `sudo` drops the SSH connection details, so `server init` cannot find sshd's port itself.
- The second firewall rule opens TCP port 443 for the reverse proxy, because the server's host firewall drops everything it was not told to open.

Confirm when asked, then `server init` installs and starts the server service. Before it finishes, it sets up the server as a device too and asks you to finish your account first.

## 3. Get the setup code

Open a second terminal on the server and run:

```sh
sudo infraternal server setup-token
```

This prints a one-time setup code that lasts 30 minutes. Running it again replaces the old code.

## 4. Create your account in the browser

Open `https://<domain>` in a browser on your own device. Enter the setup code and follow the setup pages: choose your username and display name, create a passkey (a sign-in key kept on your own device), and save the 24 recovery words somewhere safe and offline.

## 5. Approve the server's own device

Return to the terminal running `server init`. It is waiting at:

> When setup asks for this computer, press Enter here.

Press Enter. It shows a one-time join link and QR code. Open the link in the browser where you are signed in and approve it with your passkey. `server init` ends with "This computer is now a device of this server; you'll find it in Devices."

## 6. Add a second device

On the second Linux device, run the download command from step 1:

```sh
curl -fsSL https://infraternal.com/install.sh | sh
```

Then run the program it installed, as your normal user, without `sudo`:

```sh
/opt/infraternal/infraternal up https://<domain>
```

If `infraternal` is already on your `PATH`, `infraternal up https://<domain>` works too. The command asks for `sudo` itself when it needs it. It prints its own one-time join link and QR code. Open that link in your signed-in browser and approve it with your passkey. `infraternal up` then installs and starts the infraternal agent on that device and reports its status.

On macOS, follow the Mac steps in [Joining a device](/docs/hosts/joining/).

---

Behind this page: D537, #1055 and #1057.
