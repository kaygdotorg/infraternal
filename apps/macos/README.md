# infraternal for Mac (D238, #580)

A SwiftUI app with one window. It sets this Mac up in one flow, shows an honest
status, repairs and removes the install, and links the `infraternal` command into
Terminal. The Console area opens the server's web app in the browser; the native
Metal canvas replaces that area (`App/CanvasArea.swift`).

## How it is put together

The app bundles one copy of the command:

```
Infraternal.app/Contents/
  MacOS/Infraternal                         the SwiftUI app
  Helpers/infraternal                       the command, also used in Terminal
  Helpers/infraternal-desktop-helper        app windows
  Helpers/InfraternalCaptureHelper.app      screen capture and input
```

The app keeps no host record. It runs `Helpers/infraternal __app <verb>`, which
prints one JSON event per line and uses the same user-mode install, receipt, lock
and rollback as `infraternal up`
(`crates/infraternal/src/up_macos_app.rs`). The app and Terminal are one host.

| Step | What runs |
|---|---|
| Check the address | `__app check <server>` |
| Join | `__app join <server> <name>`; the passkey page opens in the system sign-in window |
| Administrator approval | when `join` or `repair` prints `helper_needed`, after its checks: root reads the bundled command as the person, checks its signature, runs `__mesh-helper-install` |
| Status | `__app status` every 5 seconds while the window can be seen |
| Repair | `__app repair` |
| Uninstall | `uninstall --agent --yes --json` |

"Connected" needs a peer handshake in the last three minutes. A server link alone
shows "Signed in · no peer path yet", as on the iPhone.

## Layout

- `Core/`: the app model and logic, without a UI framework, tested in
  `Tests/main.swift` with a fake Mac behind `MacPlatform`.
- `Shared/`: SwiftUI the iPhone can use too. `Platform.swift` is the only file
  there that names a platform framework; `scripts/macos-app-portability` checks it.
- `App/`: the Mac's views, and `MacSystem.swift` for its system calls.
- `../../ios/Shared/DeviceName.swift`: the host-name rule shared with the iPhone app.
- `../../ios/Shared/AppFonts.swift`, `WebFont.swift`, `WebFonts.swift`: the look's
  fonts, shared with the iPhone app. `Shared/LookFonts.swift` says which look is in
  effect; `scripts/macos-app-fonts` bundles the faces.

## Another app's identity

Auto-type keys its per-app rules on who an app really is (#888). That identity
comes from the running code's signature, never from the bundle id in its
`Info.plist`, which any program can claim. `Core/CodeIdentity.swift` decides it
and `App/MacCodeIdentity.swift` asks the Security framework: the signature is
checked against Apple's anchor, then against a Developer ID or Mac App Store
certificate, and only then are its signing identifier and Team ID read. The
answer is `apple:<signing id>`, `team:<Team ID>:<signing id>`, or no usable
identity for unsigned and ad hoc programs, a failed check, a program with no
bundle and a shared interpreter runtime. `scripts/macos-code-identity-check`
runs it against real processes on a Mac.

## The command in Terminal

**Add infraternal to Terminal** links `~/.local/bin/infraternal` to the installed
command. When that folder is not on the PATH, the app offers one line for the
account's login shell: `~/.zshrc` (or under `ZDOTDIR`), the first bash login file,
or fish's `config.fish`, in the form `infraternal up` writes. The app remembers the
line it added and removes it on uninstall; it never touches another line.

## Build and test on a Mac

```sh
scripts/macos-app-test
# The signed, notarized disk image, inside the Nix dev shell on the build Mac.
# The certificate arrives on standard input; see docs/operations/release.md.
export INFRATERNAL_MAC_APP_PROFILE=/absolute/path/to/Infraternal.provisionprofile
nix develop -c scripts/release/macos-signed /absolute/output --asc-dir "$HOME/.config/asc" --app-dmg
```

Use a Developer ID provisioning profile for `kayg.infraternal.mac` from the
signing team. Both Mac signing scripts embed the profile and sign the app
with its application identifier. The Console's person credential uses that
app's private Data Protection Keychain group.

## Mockups

Debug builds can show a mockup instead of the app. `scripts/macos-autotype-mock`
builds one and opens the auto-type card (#888) with made-up entries, including
the steps that associate a window with an entry, or the auto-type Shortcuts
settings page. `-AutoTypeState` opens each review state directly: a preselected
entry, a tie, an app with no code-signing identity, Careful's Touch ID step, an
entry's rows, and names too long for the card. The card opens in its real panel,
in a window frame or, with `-AutoTypeChrome floating`, as a bare card for
comparison. `App/AutoTypeCardMock.swift` lists the launch arguments and keys.
Release builds contain neither the mock nor the bare card: they compile only the
window frame.

The card itself is `App/AutoTypeCard.swift`, drawn from the plain model in
`Core/AutoTypeCardModel.swift` (what is listed, in which order, and the one rule for
what is preselected), and shown in the non-activating panel of
`App/AutoTypePanel.swift`, which keeps it out of screen captures. In this version
only the mock feeds it: nothing reads a vault or types yet.

## Not in this version

The app does not update itself. A newer disk image replaces the app; **Repair**
then updates the installed command and helper to the new build.
