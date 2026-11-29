# macOS app follow-up grill

J1412 · #580 · 2026-11-29

The Mac app opens a full window with the D238 native Metal canvas. SwiftUI
handles the controls around it. The owner approved the bundled CLI and
automatic updates by default. This page updates the
[first grill](macos-app-grill.md).

## Onboarding

| Screen | What the person sees and does |
| --- | --- |
| 1. First launch | Open the main window. If this Mac has an infraternal install, show its name and server. Offer **Use this Mac** to reuse its host record. Otherwise ask for the server address. |
| 2. Sign in or join | Offer **Sign in** to open the workspace and **Join this Mac** to add the Mac as a host. For join, pre-fill the Mac name and let the person edit it. Use the same enrollment for the app and CLI. |
| 3. Mesh setup | For a fresh join, explain why macOS needs administrator approval for the mesh helper. Ask before opening the server's approval page. Cancel returns to the join screen. |
| 4. Server approval | Open the server's own passkey page. Show the server, the Mac name for a join, and **Cancel**. If approval fails or expires, keep the form and offer **Try again**. |
| 5. Local Network | When joining, let macOS ask for Local Network access as needed. If the person declines, show which connection still works and where to change access. |
| 6. Canvas | Open the saved workspace. For a new workspace, show the empty canvas and its first action. Show mesh status. Offer CLI setup from settings. Ask for Screen Recording when the person shares a window and Accessibility when they enable control. |

**Question.** Can a person sign in and open the canvas before joining
this Mac? I recommend yes. Offer join when they first need this Mac as
a host. Put all setup screens in the main window.

## Packet path and the SIP-on check

The directly distributed Mac app can use the current user-mode utun
path. It already runs the host service as the logged-in user. A small
root helper runs on demand to set up the interface, routes, and split
DNS. It needs one administrator approval. It keeps the current host
identity, shell access, and app-window roles. D378 permits the private
macOS calls used by this release path.
[Current helper source](https://git.kayg.org/kayg/infraternal/src/commit/7eb876a8a5c0cc66816c034bdee74f355b0e8ad8/crates/plugins/mesh/src/macos_helper.rs)

Apple's packet tunnel adds System Settings VPN control, on-demand rules,
and managed VPN profiles. It can replace our root helper for the tunnel
if it covers our routes and split DNS. Apple uses a system extension for
direct Developer ID distribution. The Mac App Store also has an app
extension option. MDM can approve system extensions. The app would still
need a host service for shells and capture.
[Apple deployment guide](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
[VPN settings](https://support.apple.com/guide/mac-help/change-vpn-settings-mchlp1579/26/mac/26)
[On-demand rules](https://developer.apple.com/documentation/networkextension/neondemandrule)
[MDM system-extension approvals](https://developer.apple.com/documentation/devicemanagement/systemextensions)

**SIP-on result.** I found the signed `7eb876a8a5c0` ZIP and verified its
SHA-256 on std. NetBird SSH stopped before login because it had no trusted
host key for `mba.vpn.kayg.org:22`. The ZIP stayed on std. I could not
confirm SIP, join, or pass mesh traffic on mba. Once the key is trusted,
take the Mac lock and use a disposable test enrollment and a real mesh
peer. Check SIP, join, pass traffic, and uninstall the fixture.

**Question.** Does slice 1 need macOS VPN settings, on-demand rules, or MDM
support? I recommend the current helper for direct releases. Finish the
SIP-on check before release.
