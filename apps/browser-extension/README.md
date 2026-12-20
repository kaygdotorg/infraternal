# Browser extension peer

J1601 defines the extension side of the account peer in [#580](https://git.kayg.org/kayg/infraternal/issues/580).
The host ends the tunnel. For one terminal, the worker pins the host's key and
asks for a lease, both signed with the installation key and the tab's one-use
ticket. It then runs the packaged browser peer WASM over the server's
ciphertext-only relay (`src/opener.ts`, #784 U7a). The server routes it needs
(U7a-1) and the tab's caller (U7a-3) land separately. Until both are there, an
open is refused and the terminal stays on its server connection.

## Build

Run `bun test` from this directory. For an unsigned developer preview, run
`bun run build.ts`. It builds `dist/chromium` and `dist/firefox`. In
Chromium, load the first directory unpacked. In Firefox, load the second
directory's manifest through `about:debugging`.

`bun run build.ts --server <output>` makes the same build plus one zip
per browser, `infraternal-browser-extension-chromium.zip` and
`-firefox.zip`, with no update feed. A release builds them with
`scripts/release/extension-store` into `target/extension-store/<version>/`
for upload to the browser stores. No server serves them: the extension
comes only from the stores and infraternal.com (#952, #931 Q10, owner
2026-12-13), because a hostile server admin could swap a served package
for a fake. The release web archive refuses a build holding a
`downloads/` folder, where #784 used to put them. The web app's install prompt opens the store
listing for the browser, or the install steps on infraternal.com while
there is none (`apps/tracer/src/browser-extension-install.ts`).

One package works with any server (#580, owner 2026-12-08). It installs
with no host access. The first toolbar press opens the setup page
(`src/setup.ts`), which fills in the address of the tab the person was on
and asks the browser for access to exactly that HTTPS origin on the press
of its button. The choice is saved in extension storage
(`src/deployment.ts`), and every origin check compares against it: the
worker's sender check, the content script's page check and the signed
enrollment transcript. Chromium asks for the host and port, Firefox for
the host across ports. Both refuse private windows. Chromium 148 or later
supplies structured clone for the binary port.

Once access is granted, by setup or by the browser's own site-access menu,
the extension registers the page bridge and also runs it once in the
server's tabs that are already open, so an open infraternal page finds the
extension without a reload. The bridge posts one `present` message, and
the Settings row looks again when it hears it.

## Website releases and updates (D426, D427)

D427 selects website installs for Firefox and a private Store listing
for Chrome. The public website hosts Firefox release files and links to
the Chrome listing. A linked profile connects to the person's own
infraternal node.
Keep the extension JavaScript and WASM inside each signed package. The
website and node can supply data and ordinary web pages. Extension
signing requires the package to contain the code it executes.
[Chrome remote code policy](https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code) ·
[Firefox add-on policies](https://extensionworkshop.com/documentation/publish/add-on-policies/)

| Browser | Website install and automatic update |
| --- | --- |
| Firefox desktop | Get each XPI signed by Mozilla on the unlisted distribution channel. Serve it from the website with `Content-Type: application/x-xpinstall`. Set `browser_specific_settings.gecko.update_url` to a stable HTTPS `updates.json`. Use one add-on ID and publish higher versions by putting the new signed XPI at a versioned HTTPS URL before updating the feed. |
| Chrome private listing | Upload the ZIP with a root manifest, description and icon. Set the listing to Private and add the approved testers. The Store signs the extension and delivers updates to those testers. |
| Google Chrome on Linux, self-host evidence | Serve a CRX with `Content-Type: application/x-chrome-extension`. Keep the signing key and extension ID stable. The manifest's HTTPS `update_url` points at an XML feed with the ID, version and CRX URL. Linux supports off-store packed installs. Its external extension configuration can also point at the feed. |
| Managed Google Chrome on macOS or Windows | An administrator can install the self-hosted CRX through enterprise policy on an eligible enrolled device. macOS requires MDM, MCX domain management or Chrome Enterprise Core. Windows requires AD, Entra ID (Azure AD), or Chrome Enterprise Core. With `ExtensionInstallForcelist`, the policy URL sets the first install and the package URL normally sets later updates. Use `ExtensionSettings.override_update_url` when policy must control the feed after install. |
| Unmanaged Google Chrome on macOS or Windows | Chrome blocks off-store CRX installs. The unpacked ZIP is for manual dogfood. The private Store listing supplies normal installs and automatic updates for approved testers. |

[Firefox self-distribution](https://extensionworkshop.com/documentation/publish/self-distribution/) ·
[Firefox HTTPS update feeds](https://extensionworkshop.com/documentation/manage/updating-your-extension/) ·
[Chrome distribution](https://developer.chrome.com/docs/extensions/how-to/distribute) ·
[Chrome Linux hosting](https://developer.chrome.com/docs/extensions/how-to/distribute/host-on-linux) ·
[Chrome force-install policy](https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionInstallForcelist.yaml) ·
[Chrome update override](https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionSettings.yaml) ·
[Chrome Store visibility](https://developer.chrome.com/docs/webstore/cws-dashboard-distribution)

Use a stable update feed on the public site. Test install of version N
and a browser-driven update to N+1 on each supported channel. Confirm
that the profile identity, Pause, and site grant persist. Test a missing
package and an invalid signature. Release fixes at a higher version so
the automatic updater can deliver them. Every build is one package for
any server: the person chooses their server at setup and approves that
exact origin. Browser update checks are periodic. Verify the installed
version before switching the test node.

**Manual check before each extension release (#580).** The browser's own
"Allow" prompt is browser chrome that page automation cannot press, so the E2E
(`apps/tracer/real/extension-connect.spec.ts`) grants host access up front
and the `permissions.onAdded` path is covered only by unit tests. On Chromium,
`apps/tracer/real/extension-setup-prompt.spec.ts` answers the real prompt
with the keyboard on a display (`xvfb-run` and `xdotool`; it skips without
them): refuse, allow, change server, Disconnect (#784). Firefox has no such
spec. Run this by hand in Firefox, and in current Chrome when the spec cannot:

1. Load the new package. Open infraternal and go to Settings → You → Browser
   Extension. It says **Not found**.
2. Press the toolbar button, then **Allow and open**. The browser's real
   prompt names exactly that one server. Allow it.
3. Without reloading, the tab that was already open says **Connect this
   browser**. Connect, then Disconnect: the row says **Not found**, and the
   browser's extension details no longer list that server.
4. In the setup page, change to a second server and allow it. A page of the
   second server finds the extension, and a page of the first one no longer
   does.
5. Repeat step 2 and refuse the prompt: setup says "Not allowed" and nothing
   changes.

Write the browser names and versions on the release issue.

Later public listings can coexist with the website downloads. An
installed Firefox XPI keeps using its configured feed. Keep that feed
online if website users should stay on it. For a move to AMO, test a
signed same-ID update from the old feed that removes `update_url`.
Check the next update from AMO before retiring the old feed.
[Firefox feed retention](https://extensionworkshop.com/documentation/manage/updating-your-extension/) ·
[Firefox channel transition](https://extensionworkshop.com/documentation/publish/distribute-manifest-versions/)

Run `bun run build.ts --release dist 0.1.1` to create reproducible, unsigned ZIP inputs.
Like every build, it embeds no deployment address and installs with no
host permission; setup records the chosen server. Both release channels
remain off.

Firefox uses `browser-peer@infraternal.com` and the stable HTTPS feed at
`https://infraternal.com/releases/browser-extension/firefox/updates.json`.
The website serves the exact feed with `Cache-Control: no-store` and
versioned XPI downloads with `Content-Type: application/x-xpinstall`.
The package test advances a private feed from 0.1.0 to 0.1.1 and verifies
download bytes with a throwaway Ed25519 key. The browser-trusted update
still needs Mozilla's unlisted signing service and the Chrome private listing.

The Firefox declaration names `authenticationInfo`. Enrollment sends the
installation public key, its signature, and a one-use approval ticket to
the selected node. The worker omits cookies from that request. The private
key stays in the browser. A future terminal build also needs to account for
the transport's public keys, lease and encrypted terminal input and output
in its release disclosure. This build transmits none of that terminal data.
[Firefox data consent](https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/)

## First use and link destination (D429)

The first extension action is the toolbar button. Before a server is
chosen it opens the setup page; after, it opens that server. The product
restores the account's workspace and lets the person resume an existing
shell. The same action is available through the optional browser
shortcut. Resuming through the encrypted extension route needs the
product terminal caller and profile admission described below.

When a machine supports Browser through Screen sharing, offer an
explicit **Open in Browser** action for a link. On its first use for a site, ask which
machine should open that link and remember the choice after the person
confirms. Leave the local tab open. On later uses for the same site, send
that link to the chosen machine after the usual access checks. If the
saved choice is no longer allowed, offer the chooser again. Keep choices
with the signed-in deployment. The proposed site key is the URL origin,
including its effective port. This preference selects a destination and
the server still checks authority on every open.

Screen sharing in Console offers Screen, App, and Browser.
For example, **Add → studio-mac → Browser** opens the Browser on that
machine. A title includes the machine and the item, such as
**studio-mac → Figma** for an App. The link action needs the Browser
integration and its machine chooser. The toolbar path can ship
independently once the account and terminal calls work.
[Browser grill, round 2](https://git.kayg.org/kayg/infraternal/src/branch/j1621-browser-grill/docs/design/browser-grill-2.md)

## Connections and terminal integration

The product calls `src/tab.ts` from the account and terminal actions. A linked profile appears under its account. A new profile starts paused while enrollment is pending. After the person approves it in the product, the product passes the one-use ticket to the extension. Credentials used for signing into the product stay in that tab. Connection Details should identify the extension path and show the server path after a drop. A missing or refused extension route leaves the tab peer or server route available.

- `identity` returns the installation public key. Its private key lives in extension IndexedDB. Local `status` reports the profile ID and Pause state.
- The deployment's same-origin `approve` endpoint binds a 60-second ticket to the public key and the current unlocked web session. The worker sends the ticket and an RFC 10073 composite ML-DSA-65 + Ed25519 proof to `redeem`. It signs the exact UTF-8 bytes of `["infraternal.browser-extension.v2", origin, "redeem", ticket, rawRequestBody]` with the shared D434 module. The server pins its configured origin, verifies both parts, and uses the ticket once.
- The extension loads the bundled signature WASM on demand. It seals the two private seeds before writing them to IndexedDB and clears the plaintext seed buffer after each use. Remove any earlier preview extension and enroll again with this build.
- The worker returns a receipt to the tab. Only that tab can confirm it on the same port before the enrollment deadline. A lost reply leaves the local key paused. A fresh approval for the same key and web session recovers the profile ID while the server still holds it. The server holds grants in memory. When enrollment starts, the signed-in tab checks the saved ID. If the server no longer knows it, the worker replaces the saved key before asking for the new approval.
- Account `status` verifies the profile's originating session. Account `revoke` removes the stored profile. Committed sign-out removes the session's pending approvals and profiles. The product sends the IDs from the logout response to the worker, including from a second or reloaded tab. The worker clears the matching key and closes its ports. The enrolling tab can also stop its own pending confirmation.
- The terminal caller will need a one-use ticket bound to the account, installation, target machine and requested shell. The target machine ends the tunnel. Relay admission must reject cookies alone. The extension opener must abort the relay handshake when its signal fires. A refused extension path leaves the existing tab and server paths available. Prove same-shell resume and fallback when wiring this caller.

A toolbar click, a scoped profile operation, or traffic on an active port wakes the extension. Open and enrollment requests use one-shot deadlines. Live sockets must stop on Pause, sign-out, tab closure or hiding, and permission removal. There is no idle timer.

D427 turns extension clipboard on for the focused Screen sharing viewer when the person copies or pastes. The product must pass a user copy or paste intent from that viewer. Recheck viewer focus before applying an asynchronous result and drop it if the viewer closed or lost focus. Reuse the browser's trusted paste event and gesture-backed copy path from J1567. The packaged extension still needs the product's viewer intent handoff. See the [J1567 clipboard measurements](https://git.kayg.org/kayg/infraternal/src/branch/j1567-clipboard-probe/research/clipboard-probe/REPORT.md).

## Ordinary mesh URLs

D426 uses published HTTPS links or native mesh routes for ordinary tabs. A future browser-only path to private hostnames would need a network proxy endpoint. A scoped publish node would accept HTTPS forward-proxy requests, authenticate the installation with a grant limited to that deployment, resolve only approved mesh names, and check each exact destination and port against account rules. It would deny redirects or CONNECT targets outside that scope, avoid public DNS fallback, and expire or revoke grants. Chromium PAC and Firefox request routing would select the endpoint only for the approved destinations. The node sees HTTP contents and HTTPS tunnel destinations. HTTPS origin certificates still need browser trust.

A local infraternal agent could provide OS mesh routes or an authenticated loopback forward proxy. The OS route uses normal mesh DNS. A loopback proxy would bind only on loopback, admit only the approved browser profile, apply the same destination and account rules, and fail closed when the native mesh path goes away. A separate browser permission and an owner decision on the endpoint are needed before either proxy can be used. See the [extension grill](https://git.kayg.org/kayg/infraternal/src/branch/j1577-extension-grill/docs/design/browser-extension-grill.md).
