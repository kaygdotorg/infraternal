<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the overview of the "Get started" section, published at /docs/start/ (D317). One screen: what the section is, where its pages are, and a Planned callout for what is not built. The build adds the list of the section's pages under this text. -->
# Get started

The shortest way from a server with Infraternal on it to a terminal that keeps running when you close the tab.

## The first steps

1. **Install the server.** Download it, set it up, create your account and add your first two devices with the [server install guide](/docs/start/install/). `server init` takes the server's `https://` web address with `--public-origin` so it can also set up the server's own computer as a device. Any domain name works, public or private, with an optional port. IP addresses are refused because browsers refuse passkeys on an IP address, and `localhost` names are refused because other devices can't reach them. If you run `server init` interactively without `--public-origin`, it asks for the address in a prompt; `--json`, `--dry-run`, and `--yes` never prompt.
2. **Create your account.** When a server starts with no owner, run `sudo infraternal server setup-token` on the server to print a one-time setup code. You use it to create the first account. See [First-owner setup code](/docs/reference/keys/#first-owner-setup-code).
3. **Add a device.** On the device you want to add, run `infraternal up https://<domain>` and approve its join link in your browser. See [Joining a device](/docs/hosts/joining/).
4. **Open a terminal.** Every terminal is a session that keeps running on its device. See [What the multiplexer does for you](/docs/terminal/multiplexer/#what-it-does-for-you).

> [!WARNING] Planned
> Guides for adding a device over SSH and opening your first session are planned. They appear here when the steps they describe are final.
