<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the user-facing page "Keys and how long they last" (#302). Published at /docs/reference/keys/. It says what the code does today; where a decision is not built yet, a callout and the table say "planned". A setting that changes how long a key lasts has its own heading, named like its Settings title (D317), and its default and range are written only in that heading's [!FACTS]. Reading aids used here: GitHub-style alerts, a [!WHY] reasoning block, [!FACTS] quick facts (the "?" preview), and [^n] citations (docs-extras.ts). -->
<!-- Former slugs: keys -->
# Keys and how long they last

This page lists the keys, codes and certificates Infraternal uses, when each one expires, and what happens when something is offline.

## The short version

Most of these keys you never see. They renew by themselves while a host is online. The ones you handle yourself are your passkey, your recovery words, and the short codes that sign you in from a command line or add a host.

> [!NOTE] How to read the table
> **Works** means the version you are running does it today. **Planned** means the decision is made and it is not built yet.

### All keys at a glance

| Key | Lasts | Renewed | Today |
|---|---|---|---|
| Browser sign-in | [Browser session length](#browser-session-length) | The server side slides with use; the browser's copy does not yet | Works, with one gap (see below) |
| Passkey | No expiry | Never | Works |
| Recovery words | No expiry | New words after each use | Works |
| First-owner setup code | 30 minutes, used up only when setup finishes | `sudo infraternal server setup-token` (for a system server) prints a new one, until an owner exists | Works |
| CLI sign-in code | 10 minutes, one use | Not renewable | Works |
| CLI sign-in API key | [Keys last](#keys-last) | Renewed silently when used | Works |
| Host join token | [Add link lasts](#add-link-lasts), one use | Not renewable | Works |
| `up` join code | [Join code lasts](#join-code-lasts), one use | Not renewable | Works |
| Host certificate | 7 days | At half-life, 3.5 days | Works. Renewal after expiry is planned |
| Host CA root | 10 years | Rollover is planned | Works. Expiry warnings are planned |
| WireGuard session keys | About 2 minutes | By WireGuard itself | Works |
| WireGuard static key | [Connection keys](#connection-keys) | Automatically, with overlap | Planned |
| Node identity key | [Device identity](#device-identity) | Automatically, signed by the old key | Planned |
| Mesh SSH person certificate | 24 hours | Silently, before it runs out | Planned |

> [!WHY] Why keys expire and rotate
> A key that never changes can be copied once and used for ever, and nobody would notice. A key that ends on its own makes a copied one useless after a short time, with nothing for you to do.
>
> Renewal happens while a host is online and in touch with the server, so a host you use never notices it. Only a host that stays away for longer than a key lasts has to be added again.
>
> Waiting for a key to expire is not the only protection. Removing a host cuts it off at once, even if it is offline, and recovering your account removes every passkey and every CLI sign-in key.

## Signing in

These are the keys that get you into Infraternal, and back in when something goes wrong.

### List or revoke an API key

Sign in with `--scope keys:read` to run `infraternal keys list`.
Add `--json` for scripts. The list shows active keys on your account.
If there are more keys, pass the next cursor with `--after`.

Sign in with `--scope keys:write` to run `infraternal keys revoke ID`.
Check the name at the prompt. Use `--dry-run` to preview the revoke and
`--yes` in scripts after checking the key ID. Apps using that key lose access as soon as it is revoked.

### Browser sign-in

> [!FACTS]
> Using Infraternal renews the server's copy of the session. The cookie in your browser ends a fixed time after you signed in.

When you sign in with a passkey, the server gives your browser a session that lasts as long as [Browser session length](#browser-session-length) says. Using Infraternal keeps the server's copy alive: every use starts that time again.

> [!WARNING] Under review
> The cookie in your browser works differently today. It is written once, at sign-in, and ends that long after, however often you use it. So a browser that has been signed in for the full time asks you to sign in again, even if you used it yesterday. Making the cookie renew too is planned.

The session lives in the server's database and in that cookie, and nowhere else. While the server is offline nothing renews, and you can sign in again only once it is back.

### Browser session length

> [!FACTS]
> Default 30 days. Every visit starts the time again on the server; a browser unused for this long signs out.

This is how long the session in [Browser sign-in](#browser-sign-in) lasts.

> [!WARNING] Planned
> The control in Settings is not built yet. Until it is, the length is the default for everyone.

### Browser admin window

A passkey sign-in or renewal lets you perform ordinary browser admin actions for
60 minutes by default. Using the app does not add time. When the window ends,
you stay signed in and the next admin action asks for your passkey again.
Changes such as adding a passkey or changing the window always ask for their own tap.

The server owner can set the window to any whole number from 5 to 1440 minutes.
When you shorten it, open browser sessions use the new limit at once.

Run `infraternal sign-in <server> --scope security:admin-window` to give your
CLI access to this setting. Then run `infraternal security admin-window` to see
the current value. Change it in Settings under You and Admin Window, or
run `infraternal security admin-window set 30` and open the approval link.
Confirm the exact duration with your passkey. The CLI shows whether the change went through.

### Passkey

A passkey is a key pair on your device.[^webauthn] The private half never leaves your device, and Infraternal never sees it.

A passkey does not expire, and you can have two. It stops working when you remove it, or when a recovery replaces it. Signing in needs the server, so a passkey cannot be used while the server is offline.

![The Passkeys page in Settings, showing two passkeys set up.](figure:account-card "Settings shows how many passkeys are set up.")

### Recovery words

The 24 recovery words are your way back in when you lose your passkeys.[^bip39] They are shown once, when you create your account, and only you hold them: the server keeps a check value, not the words. They do not expire.

Starting a recovery from a device that is not signed in waits 24 hours, so that a stranger with stolen words cannot take over before you notice. Any signed-in device can cancel it, and a device already signed in to the same account skips the wait. After the wait you have until 48 hours after the start to finish.

Re-entering your words while a recovery is pending resumes that request, with the same wait and expiry. Once it expires or is cancelled, starting again creates a new request with a fresh 24-hour wait and 48-hour expiry (unless you are already signed in). Each new request notifies your signed-in devices.

> [!WHY] Why the wait counts server uptime, not the clock
> The wait and expiry count elapsed server uptime, so a clock correction cannot skip or lengthen the wait. A restart keeps the progress already recorded; the server saves it every 60 seconds and on normal shutdown, so an abrupt restart loses at most about a minute plus the downtime. Storage failures keep recovery waiting rather than crediting time that was not measured. The displayed date is an estimate and can move after a clock correction. The recovery page asks the server every minute, when its countdown reaches zero and when you return to it, and shows "Ready now" only after the server confirms. An upgrade from the older clock-based recovery ends existing requests: re-enter your words to start a fresh wait.

> [!IMPORTANT] A recovery changes everything
> A finished recovery tells signed-in devices "Recovery completed" as their connections close, signs out every session, removes every passkey and API key, and gives you new words. So each set of words works once.

### First-owner setup code

While a server has no owner yet, `sudo infraternal server setup-token` (or `infraternal server setup-token` for a per-user server), run at the server's console, prints a one-time setup code. You use it to create the first account.

The code lasts 30 minutes. It is used up only when setup finishes: your account, your passkey and the server's signed list of devices are made together. If setup does not finish in time, nothing is kept: no account, and the code no longer works.

> [!TIP]
> If the code has run out, or setup didn't finish, run the command again for a new code. Running it again also replaces the old code. Once an owner exists, there is no setup code.

### CLI sign-in code

`infraternal sign-in <server>` shows a link and a short code. You approve it in a signed-in browser with a fresh passkey tap.

The code lasts 10 minutes and works once. If you are away from the browser, it simply expires and you start again.

### CLI sign-in API key

Approving a CLI sign-in gives that device an API key, kept in a file only your user can read. How long it lasts without use is set by [Keys last](#keys-last).

The server renews a valid key silently when it is used, writing the renewal at most once per hour. The server's current lifetime setting applies on each check, including to existing keys, so shortening it can expire a key on its next use. Lengthening applies at the next successful renewal; it cannot bring an expired key back.

A key that expires needs `infraternal sign-in <server>` again. Revoking it in the app takes effect immediately; recovery removes all keys. Existing keys receive their first lifetime when the server is upgraded. Nothing renews while the CLI is offline or unused.

Commands that take `--server` and the [MCP server](/docs/reference/remote-actions/) use these keys. A key does only what its approved scopes allow, and only what your account may do. The server checks its expiry, renewal and revocation on every use.

> [!WARNING] Planned
> The Settings → Security control for the lifetime is planned.

### Keys last

> [!FACTS]
> Default 30 days without use. Range 1 to 365 days. Each use starts the time again; a key unused for this long stops working.

Until the control in Settings exists, the server's security settings API field `api_key_lifetime_days` sets it. It applies to keys on the CLI sign-in API key's rules above.

## Adding and trusting hosts

These keys let a host join, and let the server and the host trust each other.

### Host join token

Adding a host by SSH gives the host a join token. It works once, for the time [Add link lasts](#add-link-lasts) sets. A host that sends a faulty request does not use it up.

Adding the same host again replaces the token. If the time runs out, add the host again.

![Adding a Raspberry Pi: pick it from the list, continue, choose a user install, and watch the steps finish.](figure:add-host+clip "Adding a host. The join token it uses works once and runs out.")

### Add link lasts

> [!FACTS]
> Default 15 minutes. How long the one-time link, and the join token behind it, works for adding a host.

### `up` join code

`infraternal up <server>` prints a one-time join link and a QR code directly to your terminal. You approve the device in a signed-in browser with a fresh passkey tap before the link runs out. See [Joining a device](/docs/hosts/joining/).

The code works once, for the time [Join code lasts](#join-code-lasts) sets. If it runs out before you approve it, run `infraternal up` again.

### Join code lasts

> [!FACTS]
> Default 10 minutes, one use. How long the short code you approve after `up` works.

> [!WARNING] Planned
> The control in Settings to change this lifetime is not built yet. Until it is, every join code uses the 10-minute default.

### Host certificate

> [!FACTS]
> Lasts 7 days. Renewed by itself at 3.5 days while the host is online. A host that stays offline for more than 7 days must be added again.

Every host proves who it is to the server with a certificate that lasts 7 days. The Infraternal agent on the host and the server renew it by themselves over their connection once half of the 7 days are gone, so a host that stays connected never sees it expire.

The host keeps the same private key across renewals. The key is stored on the host and never leaves it. If the host certificate authority is locked when a renewal is due (see the next section), the renewal tries again every hour.

> [!CAUTION] A host that stays offline for more than 7 days
> Its certificate expires, and today it cannot renew itself. Add the host again with a new join token.

The planned change is that a host can still renew after expiry, for the time [Renewal grace period](#renewal-grace-period) sets, by proving it holds its key, unless it was removed.

### Renewal grace period

> [!FACTS]
> Default 90 days after a host certificate runs out. In that time the host renews itself by proving it holds its key, unless it was removed. After it, the host must be added again.

> [!WARNING] Planned
> Today a host that stays offline for more than 7 days must be added again.

### Host CA root

The host certificate authority (CA) signs every host certificate. Its root lasts 10 years. Its private key is stored encrypted on the server, and after each server restart it stays locked until an administrator unlocks it with their passkey.

While it is locked, running hosts keep working and renewals wait.

> [!WARNING] Under review
> No warnings before the root expires exist today. Planned: warnings at 365, 90, 30 and 7 days, and a tested rollover to a new root with an overlap.

## Between hosts

These keys protect the traffic between your hosts, and your SSH logins over the mesh.

### WireGuard session keys

Between two mesh nodes, WireGuard makes a new short-lived session key about every 2 minutes, by itself.[^wireguard] You do nothing.

If two nodes cannot reach each other, they have no session. A new one starts as soon as they can.

### WireGuard static key

Each mesh node has a long-lived WireGuard key that other nodes know it by. The decision is to replace it automatically, on the schedule [Connection keys](#connection-keys) sets, with an overlap of at least 2 minutes in which the old and the new key both work, so no connection drops.

This happens only while the host is online and can reach the server, and a key that may be compromised is replaced at once.

> [!WARNING] Under review
> This automatic rotation is not wired up yet. Today a node creates a new key each time it starts, and the key stays in memory. A mesh keeps working on its last known rules, with no time limit, when the server is offline.

### Connection keys

> [!FACTS]
> Default every 7 days, with an overlap of at least 2 minutes in which the old and the new key both work. A key that may be compromised is replaced at once.

### Node identity key

Each node also has an identity key. The decision is to replace it automatically, on the schedule [Device identity](#device-identity) sets, with the new key signed by the old one, and only while the node is online.

> [!WARNING] Under review
> Today the mesh has no separate identity key. A host's identity is its host certificate key, which stays the same when the certificate renews. The separate key is planned.

### Device identity

> [!FACTS]
> Default every 7 days. The new key is signed by the old one, and only while the node is online.

### Mesh SSH person certificate

Connecting to a host over the mesh with SSH will use a short certificate for you.[^ssh-certificates] It is valid for 24 hours by default (an administrator can set 1 to 24 hours), and it renews quietly in the background.

The key behind it is private to you. It is kept in the Secure Enclave or the TPM when your device has one, and otherwise only in memory. Renewal needs the server, so a certificate that runs out while you are offline is replaced when you are back online.

> [!WARNING] Planned
> This is not built yet. Today only the host's side of the check exists.

[^webauthn]: [Web Authentication, W3C Recommendation](https://www.w3.org/TR/webauthn-3/): how a browser makes and uses a passkey.
[^bip39]: [BIP-39, Mnemonic code for generating deterministic keys](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki): the word list and format the recovery words follow.
[^wireguard]: [WireGuard: Next Generation Kernel Network Tunnel](https://www.wireguard.com/papers/wireguard.pdf), a session key is replaced after 120 seconds.
[^ssh-certificates]: [OpenSSH certificates](https://man.openbsd.org/ssh-keygen#CERTIFICATES): how a short certificate lets a host trust a key without a list of keys.

---

A former administrator who kept an offline CA copy can still open it with
their wrapping key. Replace the CA root to stop trusting that signing key.
[CA root replacement plan](https://git.kayg.org/kayg/infraternal/issues/696)

Behind this page: D24 and D25 (passkeys, recovery words), D26 (setup code), D27 (CLI keys), D28 (sessions), D113 (recovery delay), D133 (host certificates), D134 (removal), D166 (mesh keys), D168 (host CA), D235 (mesh SSH certificates), D311 (CLI sign-in and one-command install). The lifetimes are the owner's decisions of 2026-11-01 on issues #269 (comment 72638), #285, #221 (question 6) and #263. What each key does today was checked against the code in #302.
