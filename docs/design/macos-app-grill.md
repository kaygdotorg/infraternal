# macOS app owner grill

J1412 · #580 · 2026-11-29

The owner wants the macOS and iOS apps built in parallel. Both use SwiftUI
and the same Rust client core. The Mac app must include the CLI. D238 records
this change to the 2026-11-24 plan. D277 keeps the app and its shared core in
the AGPL repository. D321 sets the existing Mac signing policy. The choices
below need the owner's answers. The mockup follows those answers.

## 1. What opens first?

A menu-bar item makes mesh status easy to check. A window gives join,
approval, and repair enough room. A window alone is simpler to build.
A menu alone saves space but makes first setup and errors harder to find.

**Recommendation.** Use both. Open the setup window on first launch. Ask for
the server address and Mac name. If the Mac has an install, show that
connection first and offer to use it. After setup, show the current connection
and its server. Keep the menu small. Show connection state, Open Infraternal,
and Open Web App. Add actions only when they work for the current connection.
Closing the window leaves the connection up.

Use the default browser for the server's web app and canvas. Start native
canvas work with the D238 Metal measurement for 10, 25, and 50 live terminals.
The native window can grow into the canvas once that work is ready.

**Question.** Do you want both the menu and window in slice 1, or a window
first?

## 2. Which process owns the tunnel?

The current user-mode install runs a per-user LaunchAgent. It uses an
on-demand privileged helper for the utun setup and needs one sudo approval
at install. It stores enrollment and mesh state in private folders under
`~/Library/Application Support/infraternal`. The system install uses a
LaunchDaemon and has its own state. The iOS extension uses the shared GotaTun
node with Apple's packet flow. Its join flow gives the server a `device`
record. An existing Mac host can also run shells and serve app windows.

Apple supports a packet-tunnel app extension on macOS through the Mac App
Store. For direct Developer ID distribution, Apple specifies a packet-tunnel
system extension. It runs in a system context and can outlive the login
session. Treat approval, VPN configuration, and ownership across Mac user
accounts as separate checks. [Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)

**Recommendation.** Use the current user-mode path for slice 1 and adopt
existing user-mode installs in place. Read the status of a system install
with the permissions already available and point the user to its CLI for
management. Use a Developer ID system extension for the later Apple-managed
packet path. Start with `NEPacketTunnelFlow` and reuse the Rust packet-flow
adapter. Measure it against the current utun path at idle and under load
before choosing a cutover. Compare throughput, CPU, memory, and reconnect
time with the same peer counts.

Make cutover an explicit operation. Check that the installed host can keep
its server record, mesh address, permissions, and key continuity. Prove
that the process handoff leaves the terminal and capture roles available.
Keep the host service under its current account for those roles. Approve
and validate the extension before the handoff. Give the tunnel to one
runtime at a time. Start the previous runtime again if the new path fails
its health check. Leave a working CLI installation in place when the
migration checks fail. Ask the owner before using any replacement
enrollment that would change the Mac's server record.

**Question.** Can slice 1 use the current helper while a separate signed VM
test proves the system extension, or must the extension ship on day one?

## 3. How does the bundled CLI work?

**Recommendation.** Ship the existing full `infraternal` CLI as one signed
binary inside the app. The SwiftUI executable launches separately. Keep one
CLI build for both the bundle and the standalone release of that version.
A managed host install can stage the same CLI into its stable install
directory so moving the app does not break a running LaunchAgent or
terminal shim. Take care to keep the signed desktop helper and capture
app discoverable. The #615 installer locates those artifacts beside its
source binary.

Offer **Install CLI on PATH** as an explicit action. Use a per-user symlink
at `~/.local/bin/infraternal` when the shell can use it. Prefer the active
managed CLI when one exists. Otherwise use the CLI inside the installed
bundle. Check for a command that would take precedence, and surface any
existing name conflict. Preserve files and links the user already owns.
If the directory is absent from PATH, show the shell hint and the full
quoted command path. Keep `/usr/local/bin` for explicit system installs.
Provide a repair action if the app moves. Remove only the link the app
created and still owns. Keep a managed host running if the user removes
just the app. Offer a separate host uninstall with its existing checks.

Use the install receipt, canonical state directory, and install lock as
the source of truth for app and CLI. Run status and lifecycle operations
through the same local owner. App-first and CLI-first joins must settle on
the same identity. If another join is in progress, show it and wait or
offer a cancel path. Perform passkey approval on the server's origin
(D239). Keep approval secrets out of command-line arguments, logs, and
view state. Validate the peer and scope of any local control interface.
If the system extension takes over later, have the CLI request lifecycle
operations from the same owner. Keep private keys with that owner.

**Question.** Do you want the per-user link plus a shell hint, or should the
app offer only the full command path until the user runs CLI setup?

## 4. What do iOS and macOS share?

The iOS branch `j1373-ios-engine-join` at `82ca095be` has a SwiftUI join
screen, browser approval, and tunnel status. It has two UniFFI crates:

- `infraternal-client-ffi` validates the server origin and builds and checks
  sign-in requests. Share these parts where the join contract matches.
- `infraternal-tunnel-ffi` links the mesh node, packet-flow adapter, and
  device link. Share this code with the later system extension. Keep its
  current mobile device enrollment separate from host enrollment until the
  server and migration contracts support the Mac host.

**Recommendation.** Share the server form, approval progress and cancel
controls, connection status, and error codes through local Swift packages.
Give each platform a small adapter for its join client, approval window,
and system permissions. Reuse the iOS recovery logic where both apps use
a packet tunnel. Keep iOS keyboard and navigation modifiers in the iOS
app. Keep menu bar, window commands, CLI installation, system-extension
approval, and host install discovery in the macOS app. Use the existing
host runtime from Swift for slice 1.

The #615 branch `j1342-macos-user-appwindows` at `7eb876a8a` has the
desktop helper and signed `InfraternalCaptureHelper.app`. Keep capture
and input with that signed identity. Screen Recording allows capture.
Accessibility allows control. Show the relevant permission only when the
user asks for that feature. A failed input approval must still allow
view-only capture when Screen Recording is allowed.

**Question.** Shall both apps share those views and state now, with their
own platform adapters?

## 5. How do we sign, ship, and update?

**Recommendation.** Start with arm64. Sign the app and nested CLI and
helpers with Developer ID Application, with hardened runtime and stable
bundle identifiers. For the later system extension, use the same team
for the app and provider, Developer ID provisioning profiles with
`packet-tunnel-provider-systemextension`, and the app's system-extension
install entitlement. Use D321's signing path on the Mac build machine.
Verify each nested signature and assess the downloaded app with Gatekeeper.
[Apple's Network Extensions entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)
[Apple's system extension installation guide](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers/)

Ship a notarized DMG through `infraternal.com/releases/…` (D401). Give the
user a clear drag to Applications step. Activation needs an app in a system
Applications directory. A ZIP is a simpler alternative. For ZIP, staple
the app and then archive it again. For testing, use Speedflight if it can
deliver the same Developer ID artifact intact. Confirm the Mac path and
who can publish to it. Use a signed edge download for the VM if Speedflight
needs a different signing or entitlement path.
[Apple's Mac packaging guide](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution)
[Apple's notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

Check our stable or opt-in edge channel under D184 and D224. Verify the
release signature and artifact hash before offering installation. For
slice 1, show an update and let the user replace the full app. Where the
app manages an installed host, use its signed refresh path and check host
health. Keep the previous release available. Test that an old app can
recover if the installer fails. Before automating app replacement, prove
that the CLI, helper, and app stay on compatible versions. For the extension,
also test approval, staged replacement, restart-required results, and
recovery from a failed update. Apple owns extension activation.
[Apple's extension activation request](https://developer.apple.com/documentation/systemextensions/ossystemextensionrequest/activationrequest(forextensionwithidentifier:queue:))

**Question.** Do you want a DMG on our signed channel for release, with
Speedflight for test delivery and a user-confirmed update in slice 1?

## 6. What must the Mac tests prove?

The read-only VM check on 2026-11-29 found arm64 macOS 26.5.2 (25F84),
Command Line Tools, SIP disabled, and zero installed system extensions.
Apple documents the deployment mechanism. Approval and a working tunnel
in our VM still need proof.

**Recommendation.** Run the first signed approval test in a clean,
disposable VM on std with stock security settings. Use the existing
`lume@infraternal-macos-01-std` VM for the other Mac workflows with the Mac
lock held. Build and drive XCUITest or cua-driver on std where Xcode and
GUI tools are available. Use a guest-side runner or the VM console to
observe guest system sheets. Record extension activation and VPN approval
as separate results. Confirm that the extension passes test traffic,
survives a UI quit, and behaves as agreed after guest logout and reboot.
Test refusal, retry, upgrade, deactivation, and cleanup. Keep changes
inside the fixture. If the VM cannot prove approval, report which step
failed and ask for another test Mac. Reserve `kayg@mba` for measurements
with a finished build and its lock held.

On the VM, install the downloaded release from Finder. Use a test account
on `test.ssh.kayg.org`. Confirm the test server has a usable mesh peer before
counting packet tests. Join from the app and from the CLI on separate runs.
Try a wrong server or name, cancel the passkey and system prompts, and retry.
Check server host count and ID, CLI status, browser access, sleep and wake,
update, uninstall, and rejoin. Check capture and control with each permission
denied in turn when that feature is present. Save a short transcript and
screenshots of the actual prompts on #580. Keep approval tokens out of
screenshots.

Propose **20 MiB** idle physical footprint for the menu app and
**20 MiB** for the future packet provider. The existing host process has
the D375 target of under **15 MB RSS**. Report each process and the
physical-footprint sum for the actual process set. Keep the RSS number
separate. Propose under **0.5% of one CPU core** for the combined steady
idle work. Use event-driven UI state. Measure CPU time and wakeups with
windows closed, no connections, one connected idle peer, and 50 idle peers.
After warmup, record five 60-second samples for each case. Report the median
and worst run. Include an open window run and a transfer run to expose
render and packet costs. Confirm on `mba` with the approved measurement
fixture. These are proposed budgets. The iOS research measured **3.45 MiB**
idle and **4.59 MiB** under load with 50 added idle peers in its macOS
engine harness. That harness measured the engine alone.
[iOS grill and measurements](ios-client-grill.md#q3-does-the-mesh-node-fit-the-network-extensions-memory-limit)

**Question.** Can we use a stock-security disposable VM for sign-off, and
are these idle budgets the right starting point?

## 7. What is the smallest useful release?

**Recommendation.** Ship the menu and one SwiftUI setup and status window.
A new user can join a Mac through the current user-mode path. A user with an
install can open and manage the same connection. Both can open the web app,
run the bundled CLI, and find an update. Support cancel, retry, and a clear
removal path. Prove both start orders against one enrollment. Use the current
web canvas for terminals and app windows.

This slice needs a supported way to call CLI setup from the GUI. The current
`up` expects a terminal. Define a small structured join and status interface
over the existing install path and use native consent for any privileged
step. Keep the shared SwiftUI views and relevant Rust bindings moving with
the iOS work. Schedule the signed system-extension trial in parallel after
approval.

**Question.** Is that enough for the first Mac release? After the answers,
the next deliverable is a mockup of first launch, existing install,
connected status, and a failed approval. Implementation follows approval.
