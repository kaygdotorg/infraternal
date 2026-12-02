# Browser extension peer

J1601 implements the extension side of the account peer in [#580](https://git.kayg.org/kayg/infraternal/issues/580). It uses the same `packages/browser-peer` engine as the tab. The integration needs J1556's worker entry point, a deployment that supports extension profile admission, and the Connections and terminal callers described below.

## Build

From this directory, run `bun test` and then `bun run build.ts https://your-deployment.example`. The package needs the shared browser peer source and its generated WASM. It produces `dist/chromium` and `dist/firefox`. Load the first directory unpacked. In Firefox, load the second directory's manifest temporarily from `about:debugging`. These directories are unsigned.

Each build selects one HTTPS deployment provisionally. The toolbar action asks the browser for that host only. It registers a top-frame content script and opens the product. The worker and content script check the full origin including the port. They refuse private windows. The user can set the optional shortcut in their browser. Chromium 148 or later supplies structured clone for binary frames. Firefox already uses structured clone. Both browsers copy the frame at the extension process boundary.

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
the automatic updater can deliver them. The preview compiles one node
address into each build. For a shared release, let the person choose
their node at setup and approve that exact origin. Browser update checks are
periodic. Verify the installed version before switching the test node.

Later public listings can coexist with the website downloads. An
installed Firefox XPI keeps using its configured feed. Keep that feed
online if website users should stay on it. For a move to AMO, test a
signed same-ID update from the old feed that removes `update_url`.
Check the next update from AMO before retiring the old feed.
[Firefox feed retention](https://extensionworkshop.com/documentation/manage/updating-your-extension/) ·
[Firefox channel transition](https://extensionworkshop.com/documentation/publish/distribute-manifest-versions/)

The two channel inputs use the same JavaScript and WASM as the previews.
They add the existing product icon and release metadata. The Firefox
input uses the proposed stable feed at
`https://infraternal.com/releases/browser-extension/firefox/updates.json`.
The release website currently rejects that feed path and serves a
versioned XPI as `application/octet-stream`. Allow the exact feed path
as mutable, and serve `.xpi` as `application/x-xpinstall`. Use the
existing versioned release paths for the signed XPI. Confirm both
response headers and Firefox's data transmission declaration before
signing. The Chrome ZIP is an input for the private listing. Each input
still targets the test deployment. A signed install and automatic
update still need a release test.

## First use and link destination (D429)

The first extension action is the toolbar button. Approve one deployment,
close all infraternal tabs, and click the toolbar while on another site.
The button opens that deployment. The product restores the account's
workspace and lets the person resume an existing shell. The same action
is available through the optional browser shortcut. The extension already
opens the chosen deployment. Resuming through the encrypted extension
route needs the product terminal caller and profile admission described below.

When the Screen sharing Browser is available, offer an explicit
**Open in Browser** action for a link. On its first use for a site, ask which
machine should open that link and remember the choice after the person
confirms. Leave the local tab open. On later uses for the same site, send
that link to the chosen machine after the usual access checks. If the
saved choice is no longer allowed, offer the chooser again. Keep choices
with the signed-in deployment. The proposed site key is the URL origin,
including its effective port. This preference selects a destination and
the server still checks authority on every open.

Screen sharing offers three kinds in Console: Screen, App, and Browser.
For example, **Add → studio-mac → Browser** opens the Browser on that
machine. A title includes the machine and the item, such as
**studio-mac → Figma** for an App. The link action needs the Browser
integration and its machine chooser. The toolbar path can ship
independently once the account and terminal calls work.
[Browser grill, round 2](https://git.kayg.org/kayg/infraternal/src/branch/j1621-browser-grill/docs/design/browser-grill-2.md)

## Connections and terminal integration

The product calls `src/tab.ts` from the account and terminal actions. A linked profile appears under its account. A new profile starts paused while enrollment is pending. After the person approves it in the product, the product passes the one-use ticket to the extension. Credentials used for signing into the product stay in that tab. Connection Details should identify the extension path and show the server path after a drop. A missing or refused extension route leaves the tab peer or server route available.

- `identity` returns the extension's Ed25519 public key. Its private key is non-extractable and lives in extension IndexedDB. `status` returns the profile ID and paused state.
- `redeem` redeems an approval ticket at `POST /v1/mesh/browser-extension/redeem`. A successful reply contains `{ "id": "<profile id>" }`. The server issues the ticket only after explicit approval in the account UI. Bind it to the authenticated account, the current session and the submitted public key. Keep the existing passkey policy.
- The product requests a second, one-use terminal ticket from a signed-in, same-origin endpoint for the enrolled profile. Bind the ticket to the profile, the approved terminal action and the current account session. Construct `ExtensionTerminalSocket` with that profile ID and ticket. Attach the socket to the existing terminal multiplexer.
- `POST /v1/mesh/browser-extension/lease` receives the shared engine's WireGuard and relay-signing public keys. Return its existing lease response shape with `relay_path: "/v1/mesh/browser-extension/relay"`. Require a valid terminal ticket and installation proof before issuing the lease or allocating a bridge. Apply the terminal action's usual access rules, including on attach. The extension-specific relay entrance uses signed lease and challenge admission. It needs no web session cookie or broad CORS grant. Apply an opening budget before authentication.
- Both extension POSTs send `Authorization: Infraternal-Extension <ticket>` and `X-Infraternal-Proof: <base64url signature>`. Verify Ed25519 over the UTF-8 bytes of the exact JSON array `["infraternal.browser-extension.v1", origin, action, ticket, rawRequestBody]`. The action is `redeem` or `lease`. Recompute the origin from deployment configuration. Verify the signature before atomically consuming the ticket. A copied ticket alone is unusable.
- `pause` closes the profile's active and pending terminals before storing the paused state. `resume` allows the next demand to open a fresh lease. After server sign-out commits, send `signed-out` with the current profile ID so the extension also deletes its local key. The server must revoke that profile with its web session and close active bridges on account-side revoke. Local cleanup alone cannot revoke the server grant.

The extension opens a peer on an approved terminal action. Closing or hiding the tab, removing host permission, pausing or signing out cancels admission and closes active sockets. MV3 background eviction also closes the path. The next approved action can wake a fresh context. The extension uses no idle timer. J1556's shared engine currently runs a 10-second WireGuard timer while a socket is open. If a stop happens during the shared relay handshake, the adapter closes a late socket when that handshake settles. An abort hook in the shared handshake is needed to cancel that interval immediately.

D427 turns extension clipboard on for the focused Screen sharing viewer when the person copies or pastes. The product must pass a user copy or paste intent from that viewer. Recheck viewer focus before applying an asynchronous result and drop it if the viewer closed or lost focus. Reuse the browser's trusted paste event and gesture-backed copy path from J1567. The packaged extension still needs the product's viewer intent handoff. See the [J1567 clipboard measurements](https://git.kayg.org/kayg/infraternal/src/branch/j1567-clipboard-probe/research/clipboard-probe/REPORT.md).

## Ordinary mesh URLs

D426 uses published HTTPS links or native mesh routes for ordinary tabs. A future browser-only path to private hostnames would need a network proxy endpoint. A scoped publish node would accept HTTPS forward-proxy requests, authenticate the installation with a grant limited to that deployment, resolve only approved mesh names, and check each exact destination and port against account rules. It would deny redirects or CONNECT targets outside that scope, avoid public DNS fallback, and expire or revoke grants. Chromium PAC and Firefox request routing would select the endpoint only for the approved destinations. The node sees HTTP contents and HTTPS tunnel destinations. HTTPS origin certificates still need browser trust.

A local infraternal agent could provide OS mesh routes or an authenticated loopback forward proxy. The OS route uses normal mesh DNS. A loopback proxy would bind only on loopback, admit only the approved browser profile, apply the same destination and account rules, and fail closed when the native mesh path goes away. A separate browser permission and an owner decision on the endpoint are needed before either proxy can be used. See the [extension grill](https://git.kayg.org/kayg/infraternal/src/branch/j1577-extension-grill/docs/design/browser-extension-grill.md).
