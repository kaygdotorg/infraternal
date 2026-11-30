# macOS app follow-up grill

J1412 · #580 · 2026-11-29

The Mac app opens a full window with the D238 native Metal canvas. SwiftUI
handles the controls around it. The owner approved the bundled CLI and
automatic updates by default. This page updates the
[first grill](macos-app-grill.md).

## Onboarding

| Screen | What the person sees and does |
| --- | --- |
| 1. Server address | Open the main window and ask for the server address. If this Mac has an infraternal install, show its server and pre-fill its name. Reuse its host record for that server. |
| 2. Passkey | Open the server's own passkey page. If sign-in fails or expires, keep the address and offer **Try again**. |
| 3. Setup | Continue the same flow after sign-in. Pre-fill this Mac's name and let the person edit it. Explain the one administrator approval for the mesh helper in this step. Keep the Mac name if server approval needs a retry. |
| 4. Canvas | Open the saved workspace and show the Mac's mesh status. For a new workspace, show the first action. Offer CLI setup from Settings. Ask for Screen Recording when the person shares a window and Accessibility when they enable control. |

The small **Not now** action in setup lets a person open the canvas when
they lack an administrator password or only want to use other hosts.
The app and CLI share one enrollment. Setup works on any network and
uses the TCP 443 relay path when UDP is blocked.

## Packet path and the SIP-on check

The owner chose the current user-mode utun path for the directly
distributed Mac app. It runs the host service as the logged-in user. A small
root helper runs on demand to set up the interface, routes, and split
DNS. It needs one administrator approval. It keeps the current host
identity, shell access, and app-window roles. D378 permits the private
macOS calls used by this release path.
[Current helper source](https://git.kayg.org/kayg/infraternal/src/commit/4bc3da555667/crates/plugins/mesh/src/macos_helper.rs)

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

**SIP-on result.** The signed `4bc3da555667` build installed in user mode
on mba with SIP enabled on macOS 27.2.1. The test server approved the Mac.
It reached the test peer through its mesh interface. All three pings
returned, with a mean round-trip time of 19.035 ms.

## Guided macOS permissions

Owner decision, 2026-11-29 (#580). Both `infraternal up` and the Mac app
must guide a person through each missing macOS permission. Detect the
missing permission. Say in one line what it enables. Open its System
Settings pane. Show one progress line while waiting. Confirm the grant
after the process that uses it can read it. Keep the checks in the
signed identity that uses the grant. D203 covers Mac user mode and
D208 requires Screen Recording for sharing and Accessibility for
control. D238 and D239 cover the native app and `infraternal up`.

Guide Local Network access for direct links to nearby peers. Use
Screen Recording when someone wants to share a window. Use Accessibility
when they ask for control. The Mac can still use a relay when Local
Network access is off. A shared window can still be viewed if the
person declines control. An expired or declined permission should
name the next action. A shell without a GUI can print the pane and
the exact bundle path. Do not mark any grant as ready based on the
Settings window opening.

### Proposed interactive CLI transcript

These lines show a person granting all three permissions. The CLI
renders them as each permission is needed. Use the shared J1436 glyphs
and its plain-text fallback. Keep the existing machine-readable output.

The CLI and Mac app must show the pane name the person sees on their
version of macOS. On macOS 27.2.1, use **Device Control and Data Access**.
On releases that label the pane **Accessibility**, use that name.
Keep **Accessibility** as the permission name in the reason, progress,
and confirmation lines.

```text
→ Local Network lets this Mac connect directly to nearby mesh peers.
→ Opened System Settings > Privacy & Security > Local Network.
→ Waiting for Local Network access…
✓ Local Network access granted.

→ Screen Recording lets this Mac share an app window.
→ Opened System Settings > Privacy & Security > Screen & System Audio Recording.
→ Waiting for Screen Recording for InfraternalCaptureHelper…
✓ Screen Recording granted.

→ Accessibility lets you control the shared window.
→ Opened System Settings > Privacy & Security > Device Control and Data Access.
→ Waiting for Accessibility for InfraternalCaptureHelper…
✓ Accessibility granted.
```

On releases that show **Accessibility**, the pane line reads as follows.

```text
→ Opened System Settings > Privacy & Security > Accessibility.
```

Both desktop permissions belong to `InfraternalCaptureHelper.app`
(`com.infraternal.desktop.helper`). In user mode on mba, its path is
`/Users/kayg/Library/Application Support/infraternal/bin/InfraternalCaptureHelper.app`.
The infraternal agent uses its own identity, `kayg.infraternal`, for
Local Network access.

| Permission | What exists in J1342 | What is missing |
| --- | --- | --- |
| Local Network | `up_macos_user.rs` waits up to 90 seconds for the user-mode infraternal agent's status file. It reports a grant or points to Local Network settings. | Open the pane when access is missing and use the shared progress and confirmation output. |
| Screen Recording | The signed capture app checks `CGPreflightScreenCaptureAccess` and asks with `CGRequestScreenCaptureAccess`. The desktop helper returns the result to the canvas. | Connect the local CLI and Mac app to the helper's existing permission check. Explain, open the pane, and wait. Confirm that the helper can capture. If macOS needs a helper restart, say so and check again after restart. |
| Accessibility | `Permissions.swift` checks both Accessibility and event posting. The app can ask macOS. J1342 keeps view-only capture available and binds a window when a late grant arrives (#615). | Open the pane for a missing grant. Wait for the helper to confirm that it can post input. Keep the capture running while the person chooses. |

The one administrator password for installing the mesh helper remains
its own step. The existing elevation message already says what the
helper does. Uninstall already explains which desktop grants macOS
keeps and how to remove them.

## Owner iPhone test

On 2026-11-29, the owner reported that Disconnect/Connect, reboot, and
Forget worked in iPhone build `202611292119`.
