# iOS join spike

`Infraternal.xcodeproj` contains a small SwiftUI app and a Packet Tunnel
extension for slice 1. The app sends device-start and redeem requests through
`URLSession` and waits for approval. While it waits it shows the request's three
match words and offers the approval link three ways: "Approve on this device"
(the server's page in `ASWebAuthenticationSession`), "Share approval link" (the
share sheet) and a QR code for another device's camera. The wait survives the app
leaving the screen (`Shared/ApprovalWait.swift`). After approval the app passes
the resulting invitation to the extension. The extension creates a P-256 key with
CryptoKit in Simulator or the Secure Enclave on a device. Once the server has
accepted a join, the extension keeps the key's handle and the certificates in its
own keychain item and resumes them at the next tunnel start, until the 7-day
device certificate ends or the server removes the device. While a join is kept,
the app offers Connect, Disconnect and "Remove this iPhone", never a second
join. The Mesh tab shows the connection and peers, and its iOS full-page screenshot
includes all form rows. Settings shows the device details, the bundled Maple Mono NF
licence and the action to remove this iPhone. Removing stops the tunnel and starts
the extension only to forget the join. The extension first asks the server to
retire this device, with a request signed by the device's own key (#726), and
only then erases its keychain item and mesh directory; the app removes the VPN
profile once the extension confirms. If the server cannot be reached or does not
know the device, nothing is erased, and Settings offers "Clear this iPhone's VPN
setup", which erases the phone's side only.
"Connected" means a peer answered a handshake recently; otherwise the app says
"Signed in · no peer path yet" and lists each peer's path. Rust builds the CSR, checks the returned
certificate, and opens the authenticated device link over HTTPS. On iPhone,
the extension starts the shared GotaTun node and enables Apple’s packet flow
after the server's authenticated policy has been applied. The device and
Simulator report extension memory samples where the extension is available.

The app icon is `App/Assets.xcassets/AppIcon.appiconset/AppIcon.png`, one
1024 px opaque image that Xcode scales for every size. Its source is
`App/Icon/AppIcon.svg`; the command to regenerate the PNG is in that file.

Build on `kayg@std` while holding `/tmp/infraternal-std-sim.lock`:

```sh
scripts/ios/build-xcframework "$HOME/.cache/codex-scratch/j1312/xcframework"
```

It first runs `scripts/ios/test-tunnel`, which tests the extension's reconnect,
packet pump and retirement logic on the Mac without the Rust libraries. That
logic lives in `Tunnel/TunnelRecovery.swift`, apart from NetworkExtension, so
those tests can reach it. Run the script alone while changing that file.

The script takes that lock itself, enters the repository's pinned Nix shell,
sets private `TMPDIR` directories inside Nix, creates the device and Simulator
XCFramework slices, generates the matching UniFFI Swift sources, and builds
the app for the assigned Simulator. Generated bindings and frameworks stay in
ignored `ios/Generated` and `ios/Frameworks` directories.

The app records `J1312_MEMORY` log entries from the extension's
`TASK_VM_INFO.phys_footprint` at idle and through each join stage. Capture the
Simulator log and run `scripts/ios/check-memory <log>`; the gate requires every
phase and enforces the 20 MiB Q3 ceiling. These values appear only in the log.

This is a Simulator spike. Device signing still needs the owner's Apple team
identifier, a provisioning profile, and the Network Extension packet-tunnel
entitlement on the app and extension targets. The device Secure Enclave path
is present in Swift source; this spike does not sign, compile, or install a
device app.

## A signed build for an iPhone

One command, from any checkout with the commit pushed:

```sh
scripts/ios/ship-iphone                   # build HEAD on std, post it to Speedflight
scripts/ios/ship-iphone --deliver none    # build and export the IPA only
```

The script copies HEAD to `kayg@std` over `netbird ssh`, builds the Rust
XCFrameworks, archives the app and its PacketTunnel extension, exports an ad
hoc IPA with Xcode cloud signing (the App Store Connect key in
`~/.config/asc` on std) and checks both bundles for the packet-tunnel
entitlement. Speedflight serves one page per app; open its link in Safari on
the iPhone and tap Install. Only phones registered on the signing team can
install it. The upload secret lives only on std
(`~/.config/infraternal/speedflight`); the script mints it on first use.
Add `--reuse-frameworks` on std to skip the Rust build for a signing retry.
Receipts and the full xcodebuild log stay on std under
`~/.cache/codex-scratch/ship-iphone/<commit>/`.

TestFlight needs an App Store Connect app record for the bundle id, which
does not exist yet (#726).
