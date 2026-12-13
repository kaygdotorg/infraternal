# macOS auto-type: the build in slices

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Build plan for #888 (with #830 for the Secrets data), 2026-12-11. It turns the
design paper `docs/design/secrets-auto-type.md` (on dev, "the paper" below) into
small slices that can each be built, tested and reviewed on their own. **This
file decides nothing.** Where the paper and this plan differ, the paper wins
until kayg says otherwise. A few points where the facts below make the paper
stricter are marked "tightens the paper", and they are listed in the owner
questions.

## Where things stand

| Part | State | Where |
|---|---|---|
| Who the target app really is (code signature) | **On dev** (slice A2, b4695477c3) | `apps/macos/Core/CodeIdentity.swift`, `App/MacCodeIdentity.swift`, `scripts/macos-code-identity-check` |
| The chooser card, its model, placement, non-activating panel, Debug probes | **Branch `jat-card`** (8d14383987 or later), not landed. It forked from dev at 2f2aca874a, **before** A2, so it does not contain `CodeIdentity.swift` | `App/AutoTypeCard.swift`, `App/AutoTypePanel.swift`, `Core/AutoTypeCardModel.swift`, `Core/AutoTypeCardPlacement.swift`, `Core/AutoTypeFocusCheck.swift`, `scripts/macos-autotype-mock` |
| `AutoTypeCardSource` (what feeds the card) | Only the Debug mock and a test fake implement it | `Core/AutoTypeCardModel.swift` on jat-card |
| A global shortcut | **Not built.** Only the Debug Shortcuts page mock | `App/AutoTypeShortcutsMock.swift` |
| The sequence language | **Not built** | paper section 4 |
| Posting keys into another app | **Not built** in the Mac app. The capture helper has a pattern to copy (`crates/plugins/desktop/native/Input.swift`: `CGEventSource(.privateState)` line 65, `postToPid` line 145, one scalar per event lines 210 to 217); the paper rules out the helper itself typing | |
| Secrets in the Mac app | **Not built.** No Secrets screen, no vault code in `apps/macos` | |
| Opening vaults from Swift | **Branch `jsec-ios-autofill`**, not landed: `SecretsVaults` in `crates/infraternal-client-ffi/src/secrets.rs` (unlock with passkey PRF or recovery key, `open_vault`, `vault_items`, `reveal_field`, `lock`) and `ios/Shared/SecretsReader.swift`. Its `SecretsVaultSource` transport is a protocol with no real implementation yet | |
| Touch ID unlock (device key plus `DeviceLocalSeal`) | **Not built.** The seal functions exist in `crates/plugins/secrets/src/unlock.rs`; the Apple Keychain wiring is missing (presets paper, "Two kinds of unlock") | |

kayg, 2026-12-11 22:46 IST, relayed by the orchestrator: "yeah that's fine,
just work on it. i mean secrets are still not in so." So the slices are built
**in order, against seams**: everything up to the real vault runs on a fake
vault, and the real vault is the last slice, which waits for the Secrets work
above.

## How the app is built and signed today (read from the scripts)

- **Release bundle**: `scripts/macos-app-bundle` compiles `apps/macos/{Core,Shared,App}/*.swift`
  with `swiftc -O` for `arm64-apple-macos26.0` (`minimum=26.0`) and links
  `libinfraternal_client_ffi.a`, the same Rust FFI as the iPhone app. So the vault code on
  `jsec-ios-autofill` can be linked into the Mac app with no new build step.
- **Signing**: `scripts/release/macos-sign-staged` signs with `--options runtime` (the
  hardened runtime) and an entitlements file that `scripts/release/macos-console-entitlements`
  writes with **one key only**, `com.apple.application-identifier`. There is **no
  `com.apple.security.app-sandbox`**: the app is **not sandboxed**. Bundle id `kayg.infraternal.mac`.
- **Tests** (as on `jat-card`, which every slice is based on): `scripts/macos-app-test` builds
  `Core/*.swift`, `Shared/*.swift`, `App/Mac*.swift`, `App/AutoTypeCard.swift`,
  `App/AutoTypePanel.swift` and `Tests/*.swift` into one test binary (no XCTest), type-checks
  the whole app at **macOS 14** with and without `-D DEBUG`, then runs `macos-app-portability`
  (AppKit names only in `App/MacSystem.swift`, `App/MacAppDelegate.swift`,
  `App/AutoTypePanel.swift` and `Shared/Platform.swift`; on dev the list lacks the panel) and
  `macos-app-doc-check` (a `///` above every declaration). Each slice that adds an `App/` file
  which names AppKit adds that exact file to the portability allow list in the same commit.
- **Debug mocks**: `scripts/macos-autotype-mock` builds a Debug-only app with its own bundle
  id, opened with launch arguments. It never ships.
- **hd01 has no Swift compiler.** Each slice is written on hd01 and compiled and run on std or
  mac01 through the orchestrator (JIOS-BUILD).

Two consequences for the plan:

1. Pure logic goes in `Core/` so the test binary covers it. Anything that calls AppKit,
   Carbon, Quartz events or Accessibility goes in an `App/Mac*.swift` file behind a protocol in
   `Core/`, so tests drive a fake. That is the pattern `MacCodeIdentity.swift` already follows.
2. The Accessibility grant is tied to the app's code signing requirement. An ad hoc Debug build
   gets a new one on every rebuild, so **a Debug mock that posts keys must be granted again after
   each build** on mac01, and it must have its own bundle id (it does) so it never takes the
   release app's grant. Every probe script says so in its usage text.

## macOS facts, checked on 2026-12-11

Each fact has its source. "Measure" means no source settles it and a slice's
probe must.

### The global shortcut

| Way | Permission | What it sees | Notes |
|---|---|---|---|
| **Carbon `RegisterEventHotKey`** | **None** | Only its own chord | Apple's frameworks engineer, on macOS 15 (developer forum thread 763878, quoted in [KeyboardShortcuts #176](https://github.com/sindresorhus/KeyboardShortcuts/issues/176); the forum thread itself was not opened): "macOS Sequoia now requires that a hotkey registration use at least one modifier that is not shift or option". The error -9868 is a developer's own observation in that thread, not Apple's. In the same thread a user relays Feedback Assistant saying it was fixed in **15.2** (one tester disputed it on a 15.2 beta, later reports say it works again); none of that is Apple's own statement, and a third-party report there says it only ever hit sandboxed apps. A further third-party report in that thread: "While secure input mode is active even non-sandboxed apps can not make use of shortcuts that consist of single keys, opt+key or shift+opt+key". **Measure** on macOS 26 whether a Command or Control chord fires while Secure Event Input is on. |
| `NSEvent.addGlobalMonitorForEvents` | Accessibility for key events ([Apple](https://developer.apple.com/documentation/appkit/nsevent/addglobalmonitorforevents(matching:handler:)): "Key-related events may only be monitored if accessibility is enabled or if your application is trusted for accessibility access") | **Every key** sent to other apps | Cannot swallow the chord, so the target app also gets it. It is a key logger by construction. |
| `CGEventTap` (listen-only) | **Input Monitoring** (`kTCCServiceListenEvent`; DTS, quoted [here](https://nosleeplab.com/notes/cgeventtap-intercept-cmd-q-repost-without-loop): "To listen for keyboard events you'll need the Input Monitoring privilege") | Every key | The paper already rejects it. |

**Plan: `RegisterEventHotKey`, and every shortcut must hold Command or
Control.** The paper's Shortcuts rule allows "at least one of Command, Control
or Option". Option alone was refused on 15.0 to 15.1, and Option or Shift
chords are reported to stop under Secure Event Input. **Tightens the paper**
(owner question 2).

### Posting the keys

- **`CGEvent.postToPid(_:)`** ([Apple](https://developer.apple.com/documentation/coregraphics/cgevent/posttopid(_:)), macOS 10.11+)
  sends an event to one process. Per `CGEvent.h` as quoted [here](https://nosleeplab.com/notes/cgeventtap-intercept-cmd-q-repost-without-loop),
  it enters "immediately before any event taps instantiated for the specified process", so a
  **session-wide tap does not see it**; a tap placed for that process, or the process itself,
  does.
- **`keyboardSetUnicodeString`** ([Apple](https://developer.apple.com/documentation/coregraphics/cgevent/keyboardsetunicodestring(stringlength:unicodestring:))):
  "application frameworks may ignore the Unicode string in a keyboard event and do their own
  translation based on the virtual keycode". The 20 UTF-16 unit cap is **not in Apple's docs**:
  it is reported on [Stack Overflow](https://stackoverflow.com/questions/48158421/cgeventkeyboardsetunicodestring-only-processing-up-to-20-characters)
  and hard-coded as `MAX_UNICODE_STRING_LENGTH = 20` in the [`cgevents` crate](https://docs.rs/cgevents/latest/cgevents/).
  The plan posts one scalar (one or two UTF-16 units) per event anyway, as `Input.swift` does.
- **Permission to post**: since 10.15 posting is its own privilege, `kTCCServicePostEvent`,
  checked with `CGPreflightPostEventAccess` and requested with `CGRequestPostEventAccess`. It
  shows in System Settings **under Accessibility** (DTS, same source; and an App Store
  developer's account on [Stack Overflow](https://stackoverflow.com/questions/61847744/can-an-app-in-the-mac-app-store-ever-get-accessibility-permission)).
  The `cgevents` crate notes the system **drops an event silently** when the permission is
  missing, so the slice preflights before every run and fails closed.
- **Reading the focused element** (title, role, subrole, `CFEqual` handles) is the
  Accessibility API and needs the Accessibility grant (`AXIsProcessTrusted`). Today
  `Core/Permissions.swift` only holds grants another process reports: Local Network from the
  infraternal agent, and the two desktop permissions from the **capture helper**, whose
  Accessibility entry is named for the helper. The app's own grant, a second
  Accessibility entry (paper section 5), is not checked anywhere yet; S5 adds it.

**Plan: one permission, Accessibility.** No Input Monitoring, no Screen Recording.

### Setting a value through Accessibility instead of typing

`AXUIElementSetAttributeValue(kAXValueAttribute)` writes a value into one element
directly. Reports differ on what it does:

- A third-party page ([macos-use.dev](https://macos-use.dev/alternative/applescript-vs-accessibility-api))
  claims synthetic keys are dropped while a password field holds secure input, and that an AX
  value write "bypasses the input event tap entirely".
- A merged pull request in an automation tool ([trycua/cua #8085](https://github.com/trycua/cua/pull/8085))
  found an AX value write on a native text field "never goes through AppKit's field editor, so
  a control bound to a model kept its old value"; it keeps AX writes only for secure fields and
  reports web content as "unproven".
- WebKit once inserted nothing into password fields through AX
  ([bug 241613](https://bugs.webkit.org/show_bug.cgi?id=241613), fixed 2022).

So an AX write may not fire a web page's input events, may not reach a bound model, and
**cannot do Tab or Enter**. **Plan: typing only. An AX value write is a candidate the
secure-input probe measures** and brings to kayg (owner question 4). It is never used
silently.

### Secure Event Input

- Apple, [TN2150](https://leopard-adc.pepas.com/technotes/tn2007/tn2150.html) (2007, archived
  copy; the developer.apple.com page is retired): secure event input stops "keyboard intercept
  processes" (a seized HID device, an event tap, `GetKeys`) from receiving keys, and since a
  10.4 security update this holds **"whenever any process has enabled secure event input,
  whether that process is in the foreground or background"**. `NSSecureTextField` turns it on
  when it is focused. TN2150 says nothing about **posted** events.
- Third-party claims that posted keys are dropped while it is on: the page above and the
  snippet tool report the paper already cites. **Not Apple's.** **Measure** (slice S8).
- Detecting it: `IsSecureEventInputEnabled()` (Carbon, public). **Who** holds it is the key
  `kCGSSessionSecureInputPID` in `CGSessionCopyCurrentDictionary()` or the IORegistry
  `IOConsoleUsers` entry ([alexwlchan](https://alexwlchan.net/2021/secure-input/),
  [openlogi-hook source](https://docs.rs/crate/openlogi-hook/latest/source/src/macos/secure_input.rs)).
  That key is **not in the SDK headers**, and the second source measured on macOS 26 that a
  background holder is attributed to the frontmost app. **Plan: use only the public boolean for
  decisions; the pid is shown as a hint at most, never trusted.**

### Keyboard layouts

Virtual key codes are positions on an idealised ANSI keyboard, not characters (Ken Thomases on
[Stack Overflow](https://stackoverflow.com/questions/18408565/map-nsevent-keycode-to-virtual-key-code)).
Mapping a character to a key code under the current layout means reading the layout's
`uchr` data (`TISCopyCurrentKeyboardLayoutInputSource`, `kTISPropertyUnicodeKeyLayoutData`)
and searching it with `UCKeyTranslate`, where a dead key returns no characters and sets a
dead-key state ([Stack Overflow](https://stackoverflow.com/questions/8263618/convert-virtual-keycode-to-unicode-string)).
**Plan: the Unicode route by default (layout-free); a key-code route per entry or app, built
from the layout at the start of each run, refusing any character the layout cannot make
without a dead key.** The refusal **tightens the paper**, which allows a dead key followed by
Space; owner question 7. The layout calls (`TISCopyCurrentKeyboardLayoutInputSource`,
`UCKeyTranslate`) run on the main thread only. kayg types on Colemak-DH, so Colemak is in every layout test.

### Sandbox and hardened runtime

- The app is **not sandboxed** (above). Event posting to other apps and the Accessibility API
  are not available to sandboxed apps in practice (the App Store question above), so this is
  required, and it is how the app is already built.
- The **hardened runtime** is on. Its exceptions are JIT, unsigned memory, DYLD variables,
  library validation, executable memory and debugging, plus resource entitlements (camera,
  microphone and so on) ([Apple](https://developer.apple.com/documentation/security/hardened-runtime)).
  **None covers posting events, Accessibility or Carbon hot keys, so no new entitlement is
  needed.** The app must keep library validation on: it is what stops a same-user process
  injecting a dylib into the process that holds the vault.
- Notarization requires the hardened runtime (same page). The Developer ID profile for
  `kayg.infraternal.mac` was missing on 2026-12-10 (#861, owner question Q1 there); a
  release that types needs it, because the Accessibility grant follows the signing identity.

## The slices

Each slice: one branch (`jat-s<N>-<name>`). S1 to S3 need only the card and are stacked on
`jat-card`. **S4 and later need A2's `CodeIdentity`, so they are based on `jat-card` merged with
a dev that contains b4695477c3** (or on `jat-card` once it is rebased onto such a dev). Once
`jat-card` lands, every slice moves onto dev under new names. Each slice has atomic commits
with D345 doc comments, tests in `Tests/main.swift`, and a fresh strict review before it is
handed over. Gates for every slice, unless a slice adds
more:

- hd01: `python3 -I scripts/macos-app-doc-check`, `diff-practices.py docs` and `sleeps` against
  the base, `no-middle-dot.py`, duplicate basenames, `git interpret-trailers --parse` empty.
- std or mac01: `scripts/macos-app-test` (tests, both type-checks at macOS 14, portability,
  doc check), plus the slice's own probe. Probe output and screenshots go to
  `$HOME/.cache/codex-scratch/<job>/evidence/` and onto #888 with `issue-attach`.

**Ordering.** S1 to S3 are pure logic, testable without a target app. S4 feeds the real card
from a fake vault. S5 and S6 are the first slices that touch the system, each behind a
protocol with a fake, each with a Debug probe. S7 is the failure cases. S8 is the end-to-end
probe. S9 is the real vault, and it waits for Secrets.

### S1. The sequence language (Core, pure)

**Scope.** Parse a sequence string into a list of steps, and refuse anything outside the
medium set (paper section 4). No secrets: the parser sees placeholders, never values.

- Steps: literal text, field placeholder (`{USERNAME}`, `{PASSWORD}`, `{URL}`, `{NOTES}`,
  `{TITLE}`, `{TOTP}`, `{S:name}`), special key (`{TAB}`, `{ENTER}`, `{ESC}`, `{HOME}`,
  `{END}`, `{BACKSPACE}`, `{DELETE}`, arrows, `{F1}` to `{F16}`), Shift held for one key
  (`+`), `{LEFTBRACE}`, `{RIGHTBRACE}`, `{DELAY n}` and `{DELAY=n}`.
- Refused with a reason: `^`, `%`, `#` modifiers, `{INSERT}`, `{CAPSLOCK}`, `{PGUP}`, `{PGDN}`,
  `{CLEARFIELD}`, `{KEY X}` and any repeat count, `{REF:...}`, `{T-CONV...}`, regular
  expressions, unknown placeholders, unbalanced braces.
- Caps (named constants, each a default to confirm): total length 1 024 UTF-16 units, 256
  steps, one delay 10 000 ms, all delays together 30 000 ms, typing delay 500 ms per key.
- Output: steps plus a summary by field kind ("User name, Tab, Password, Enter") for the card,
  which never shows literal text.
- Each step is classified: does it **move focus** (Tab, Shift+Tab, Enter followed by a delay)
  and is it a **secret** field (password, a protected custom field) or the code. The code is
  not a secret for the secure-field rule only; for everything else (per-key focus check, focus
  settle, the locked buffer) it is **guarded like a secret** (paper section 1).

**Files.** `Core/AutoTypeSequence.swift`, tests in `Tests/main.swift`.

**Gates.** Positive and negative tables from the paper's section 7 parser rows; a generated
input run (a seeded loop of random strings, bounded count, in the test binary) that checks
the parser never traps and always ends; a test that the parser has no `NSRegularExpression`
and no `Regex` (a source grep in the test, like the portability check).

**Reviewer proves it** by reading the grammar and the refusal table against paper section 4,
and by running `scripts/macos-app-test` on std.

### S2. The typing run (Core, pure state machine)

**Scope.** Turn parsed steps into key events and drive them through two protocols, with every
check from paper section 1 steps 2, 5 and 6:

- `AutoTypeKeySink`: posts one key (a scalar, or a special key with Shift or not) to a pinned
  process; reports a refusal.
- `AutoTypeFocusReader`: reads the frontmost pid, the focused window and element as opaque
  handles with an equality test, the element's role and subrole, the window title, and the
  physical modifier state.
- A clock protocol for delays and caps (no wall-clock sleeps in tests; `// sleep:` lines where
  D351's sleeps row needs them).

Rules it enforces, each with a stop reason:

A **guarded** field is a secret field or the one-time code: rules 3 and 5 apply to both.

1. Wait until Command, Control, Option and Shift are all up, within a cap; else type nothing.
2. Before the first key: the pid, window and focused element equal the press snapshot. Focus
   comes back asynchronously after the card or the unlock prompt closes, so the run **polls
   within the focus-return cap** (paper "Measure in the build" item 6) until all three match,
   and stops when the cap ends.
3. Before every key inside a guarded placeholder: the same, and the element is unchanged.
4. Between groups elsewhere: pid and window unchanged, the element unchanged while the
   sequence has not moved focus, and the title still matches the rule.
5. After a focus-moving step before a guarded field: wait in two phases (element differs from
   the one before the key, then two spaced reads agree), within the settle cap; then pin the
   new element. **Exempt from "differs"**: an opaque target with the local opt-out (a
   terminal, a virtual machine, a remote desktop), where Tab does not move the accessibility
   element; there the element must stay unchanged, and an element that is unavailable (the
   usual case in a virtual machine or remote desktop) counts as unchanged while it stays
   unavailable and the process and window are pinned (paper class 3). For `{ENTER}{DELAY n}` the cap
   is counted from the start of the pause (paper Measure item 1; default: the run stops if the
   element has not changed by the end of the cap).
6. A secret goes only into `AXTextField` with subrole `AXSecureTextField`. A visible text role
   is always refused. An opaque element is refused unless the opt-out for (app) or (entry,
   app) is set, and never for a target with no usable identity (`AutoTypeAppIdentity.none`).
   A computed code may go into a visible `AXTextField`.
7. Stop at once, wipe and report on any refusal from the sink.

**Files.** `Core/AutoTypeRun.swift`; fakes in `Tests/Fakes.swift`.

**Gates.** The fake window that records key events (paper section 7): every positive and
negative row that is about focus, modifiers, roles and stops, including focus moving in the
middle of a `{TOTP}` value, focus returning late after the card (within and past the cap),
and Tab in an opted-out terminal versus a terminal without the opt-out. The run must post
**nothing** when any check fails before the first key, which a test asserts on the recorder.

**Reviewer proves it** from the test table alone, mapped row by row to paper section 7.

### S3. The secret buffer (Core)

**Scope.** A value that is typed lives in one buffer type and nowhere else.

- `AutoTypeSecret`: a fixed-capacity buffer of `UniChar` from `mmap` (page-aligned, its own
  pages), `mlock`ed, wiped with `memset_s` on `wipe()` and in `deinit`, no `String`, no
  `Codable`, no `CustomStringConvertible` (its description is "AutoTypeSecret(hidden)"), and
  iteration by scalar for the run in S2.
- A run reads each field, the computed code included, **at the moment of its group**, into a
  fresh buffer, and wipes it when the group is sent or the run stops.
- A value longer than the capacity (4 096 UTF-16 units) is **refused before its first key**,
  never cut short; a test checks that a long field stops the run with nothing of it typed.
- The process sets `RLIMIT_CORE` to 0 at start (paper section 3 and D432), unless the app
  already does; S3 checks and adds it in `MacAppDelegate` if missing.

**Files.** `Core/AutoTypeSecret.swift`; a line in `App/MacAppDelegate.swift`.

**Gates.** Tests: after `wipe()` the pages read back zero; the description and debug
description hold no character of the value; `mlock` failure is a typed error and the run
refuses (fails closed) rather than typing from unlocked memory.

**Reviewer proves it** by reading the type (no escape route to `String`) and the tests.

### S4. The live card source over a fake vault (Core plus App)

**Scope.** A real `AutoTypeCardSource`, `LiveAutoTypeSource`, that builds the card from a
**vault protocol** instead of the Debug mock, and runs the unlock gate. Nothing real is
behind the protocol yet.

- `AutoTypeVault` protocol: lock state; entries as `AutoTypeEntrySummary` (names, user names,
  masks, sequence summaries from S1, never a secret); rules and associations for matching;
  `read(field:of:into:)` that fills an S3 buffer; and a "second password" flag per vault (the
  vault's own crypto enforces it). The **"Ask every time" switch is not on the vault
  protocol**: it is device state, read from the device preset record beside the preset
  (presets paper, "Where the preset lives"), so a hostile server or a collaborator editing the
  vault cannot clear it. A test: a vault whose data says "don't ask" still asks when the
  device's switch is on.
- **Unlock gate per device (D503).** S4 reads the preset and the per-vault switches through an
  `AutoTypePresetStore` protocol with a fake. **The real store is not built here**: it belongs to
  the Mac Secrets work and is wired in S9, with the presets paper's rules (Balanced written on a
  first start with no sign-in state, Careful and nothing written on a keychain error other than
  not-found, the preset and switches parsed as one record, backup exclusion on the directory).
  The real store keeps them in this device's own preset file, a dedicated subdirectory of `~/Library/Application Support/` excluded from backup, **never
  `UserDefaults` or Preferences** (presets paper, "Where the preset lives"), and never from the
  vault or the server. A missing or unreadable preset after sign-in **fails closed to
  Careful**. While locked or gated, `entries` and `matches` are empty: the app keeps no title,
  URL or rule readable while locked (paper section 1, step 3). Careful: Touch ID on every press. Relaxed and Balanced:
  the card opens at once while unlocked. Locked: unlock first. An "Ask every time" vault asks
  on every press in every preset. A second-password vault follows its fixed clock and Touch ID
  never stands in for its password. A press slides the app's lock clock, never the
  second-password clock. Until the Touch ID slice in S9, "unlock" in this slice is the fake's.
  `AutoTypeCardGate` (only `.open` and `.touchID` on jat-card) gains the second-password
  prompt and the passkey route for a Mac without Touch ID; with no route, the gate refuses.
- **Identity bridge.** The press resolves the target with dev's `CodeIdentityResolver`
  (`CodeIdentity`, eight no-identity reasons) and maps it to the card's `AutoTypeAppIdentity`
  in one tested function: `apple` and `team` keep their ids, and **every** no-identity reason
  maps to `.none` (fail closed), with a test per reason.
- Matching: the target from the press (pid, identity, title) against the rules, with the
  card's existing `AutoTypeTitlePattern` (`*` and `?`, case-insensitive, no regular
  expression), hardened here to refuse a pattern of only wildcards or with no fixed text, and
  the card's existing `AutoTypeCardPlan.normalised` for identity and title.
- **Review and trust, as the paper says (section 4), behind a mark-store protocol.** In this
  slice the store is a fake keyed by the same inputs, because `MarkKey` lives in Rust (S9). The
  rules it must hold, each tested:
  - every non-default sequence in an imported or shared vault (an entry's own, an
    association's, and an inherited group `default_autotype_sequence`) stays off until
    reviewed, keyed by (vault, scope, entry, defining group, window pattern, exact text);
  - the four separate domains (sequence review, app-binding review, rule trusted, secure-field
    opt-out), with the pattern kind and the namespaced field key (`std:`, `custom:`) and
    `assoc_hash` bound in, so a re-pointed or edited rule is unreviewed again;
  - Undo, Delete, Untrust, clearing a custom sequence and revoking an opt-out purge their marks,
    so a rolled-back vault or a collaborator re-adding a rule comes back unreviewed;
  - a non-empty field key types only that field and ignores sequence text; `rules.v1` wins over
    `apps.v1`; `associate(...)` writes `rules.v1` only, marks the new rule reviewed on this
    device, never trusted unless asked, and never marks an unreviewed imported sequence
    reviewed; a mark that arrives inside a vault is ignored.
- `type(entry:field:)` hands the S1 steps and the S2 run a reader that pulls each value from
  the vault into an S3 buffer.
- Lock, sleep, screen lock, fast user switch **and any preset change** close an open card and
  wipe any run; tightening the preset also clears the opened vault (paper "Reuse of the presets'
  holds"; the presets paper's listeners, added in `MacSystem` if not present).

**Files.** `Core/AutoTypeSource.swift` (the source and its matching), `Core/AutoTypeGate.swift`,
`Core/AutoTypeMarks.swift`, `Core/AutoTypeIdentityBridge.swift`, `Core/AutoTypeSession.swift`,
the lifecycle listeners in `App/MacSystem.swift`; `Tests/FakeVault.swift`.

**Left for S9, on purpose.** S4 tests every mark rule, but the card's own review, Undo,
Delete and Untrust actions, which call them, are wired in S9 with the real mark store.
Until then an imported rule or sequence stays off, which fails closed. S9 also adds the paper's
title-only weak hint for an association whose hash matches no rule, and for a tab rule while
the extension channel is missing; S4 drops both.

**Gates.** Tests for the preset table, ask-every-time, the second-password clock, the
fake preset store's missing, corrupt and error answers (each means Careful), the card closing on a
preset change, empty `entries` and `matches` while locked, the identity bridge, every negative
row of the paper's section 7 about review, trust, `assoc_hash`, purging and imported marks,
the preselection rule (only a verified site or a reviewed and trusted rule, never on a tie), a
no-identity target never preselected, and that `entries` and `matches` hold no secret (a test
walks them with `Mirror` and checks no fake secret substring appears). Debug: the existing
mock gains `-AutoTypeSource live`, which runs `LiveAutoTypeSource` over the fake vault so std
can shoot the card from the real source.

**Reviewer proves it** by the tests and a side-by-side shot of the mock and live-over-fake
cards on std.

### S5. Posting keys and reading focus (App, behind S2's protocols)

**Scope.** The real `AutoTypeKeySink` and `AutoTypeFocusReader`.

- Sink: `CGEventSource(stateID: .privateState)`; a key down and key up per scalar, each with
  `keyboardSetUnicodeString` of one scalar and its flags set explicitly (empty, or Shift
  alone), and a stated virtual key code. `Input.swift` uses `virtualKey: 0`, which is ANSI A, so an app
  that ignores the text would get "a" for every character; S5 names the code it uses in a
  constant with that reason, and the probe records what a target that ignores the text
  receives. Every event goes to the pinned pid with `postToPid`. Special keys use their virtual
  key codes; Shift is a flag on that one key only. Which route (Unicode or key code) an entry or
  app uses is the per-entry or per-app choice the paper describes, never inferred from the
  field's class. **Both `AXIsProcessTrusted()` and `CGPreflightPostEventAccess()` are
  checked before every run**, because a missing permission drops events silently.
- `postToPid` returns nothing, so **the sink cannot see a dropped key**. Its "refused" answer
  covers only what it can check: permission, and that the pinned process is still the one
  pressed over. As built: a process mark is read when the sink is made and compared before
  **every key**: the kernel start time (`proc_pidinfo`, `PROC_PIDTBSDINFO`), which a reused pid
  changes, plus the executable path (`proc_pidpath`), which exec into another program changes
  (exec keeps the pid and the start time). The kernel's pid version would also catch exec, but
  its call has no public header, and a hand-declared private layout was rejected. A process
  whose mark cannot be read is refused. The mark covers pid reuse and exec into another path,
  per key. It does not cover a re-exec of the same path after the file there was replaced, so
  the per-group code identity re-check first planned here **stays**, and S7 owns it (below).
  `NSRunningApplication.launchDate` was rejected: it is nil for many processes, and nil equal
  to nil passed. The mark must be taken at the press, not when the sink is made after the card
  closes (an exec while the person picks an entry would otherwise match the new program): S6's
  press snapshot reads it, and the sink takes it as a required `pressed:` argument and refuses a
  process that no longer has it. Whether a key arrived is only ever proven by a probe, never
  assumed. The sink builds one stroke (key code and Shift) per key and holds no character in
  any array; on the Unicode route the character goes from the run's key into a zeroed
  two-unit stack buffer.
- Key-code route: per entry or app, built from the current layout's `uchr` at the start of the
  run; a character the layout cannot make, or that needs a dead key, refuses the run before the
  first key, values included: a sink that cannot type every character makes the run lend each
  value once before the first key to check it (stop reason `layoutCannotType`). The main key
  block (no modifier, then Shift) is mapped before the keypad, so `*` is Shift-8. The map keeps
  the keyboard type it was read for and every event carries it. A layout change during the run
  stops it: the input source ID is read before the map is built and compared before every key.
  The input source changes notification was rejected, because a distributed notification is
  held back while the app is in the background, which is always the case during a run.
- Focus reader: as built it starts from the system-wide element's focused application (so it
  sees focus move to another app), with `AXUIElementSetMessagingTimeout` (0.25 s until
  measured) on every element before any call, `kAXFocusedWindowAttribute`, `kAXFocusedUIElementAttribute`, role
  and subrole, handles compared with `CFEqual`, never `_AXUIElementGetWindow`. Modifier state
  from `CGEventSource.flagsState(.hidSystemState)`.
- Permissions: a new app-side permission (its own type, `AutoTypePermission`, not a case of
  `Permission`, so the This Mac list at `App/ThisMacView.swift` (`Permission.allCases`) does not
  show it before auto-type is on; its entry is the app's own name, not the helper's, and it has
  no helper-reported request) checked **in process** with `AXIsProcessTrusted()` and
  `CGPreflightPostEventAccess()`; a test makes sure the helper's report never satisfies it. It is
  asked for with `AXIsProcessTrustedWithOptions`, and the pane is opened through the existing
  pane-opening code, **only when the person first turns
  auto-type on**, never at launch (owner question 3).

**Files.** `App/MacAutoTypeKeys.swift`, `App/MacAutoTypeFocus.swift`, `App/MacAutoTypeLayout.swift`
(`@MainActor`: the layout calls are main-thread only), each added by name to the portability
allow list.

**Gates.** Debug probe `-AutoTypeTypeProbe`: the mock opens its own stage window with a plain
`NSTextField` and an `NSSecureTextField` in a **second Debug process** (so the target is
another app), types a fixed fake value from a test vector (ASCII, a character above the basic
plane, 40 characters, a Colemak-only check under the key-code route), and the stage prints
what it received, its field's role and subrole and the time per key. Pass is an exact match.
Run on mac01 after granting Accessibility to the Debug build. Also on mac01: TextEdit as a
foreign target, read back with Accessibility. The probe also prints the cost of the sink's
per-key checks (`per-key-checks-us`). As built, `scripts/macos-autotype-type-probe` builds the
mock ad hoc signed to `~/Library/Caches/infraternal-autotype-type-probe/InfraternalMock.app`
(bundle `kayg.infraternal.mac.mock`), prints its path and code hash, runs the two modes, and
`revoke` resets the grant and deletes the build. The grant on mac01 waits for the owner (morning
question 10: grant to the Debug mock only, revoke after). Still to add: a clipboard watcher
during the probe, and the Colemak vector (it needs that layout selected on mac01).

**Reviewer proves it** from the probe lines and timings in the issue, and by reading that the
sink never logs a scalar.

### S6. The global shortcut and the real Shortcuts page (App plus Core)

**Scope.** `RegisterEventHotKey` per action row (paper section 5), and the Shortcuts settings
page made real.

- Core: `AutoTypeShortcut` value (key code, modifiers), validation (**must hold Command or
  Control**; tightens the paper), clash checks against the other rows and a shipped table of
  known chords (Terminal's Control-Command-V first), stored in this device's settings only,
  never synced, with a per-row on and off switch.
- App: `MacAutoTypeHotKeys` registers each enabled row on the main thread; a registration error is shown on the row
  ("another app holds this shortcut") and the row stays off. The handler takes the press
  snapshot (frontmost pid, identity, window, focused element, title) **before** anything else
  runs, then opens the card with that action.
- The default chord is the conservative one from the paper, **Control-Option-Command-V**,
  marked as a default to confirm in code and on the morning list (owner question 1).
- The existing `AutoTypeShortcutsMock` view is reused for the real page with the mock data
  replaced; no new basic UI.

- Clash with the system's own shortcuts (paper Measure item 5): **default skipped**, because
  the system's symbolic hot key settings are undocumented; the probe records whether they can
  be read on macOS 26, and the clash check uses only the other rows, a failed registration and
  the shipped table until then.

- As built: registration is exclusive, so keys another app registered first fail on their row
  ("Another app holds this shortcut, so it's off.") instead of both apps acting; the row's
  switch is kept, so it works again when the other app lets go. Nothing is registered while a
  row records, so the pressed chord reaches the page. The recorder is a local key monitor,
  only while a row records. Auto-type's own switch is the page's first row, off until turned
  on, and the permission is asked for the first time only. The page is in no sidebar yet and
  release builds register nothing until the card behind a shortcut exists (S8 wires both for
  Debug, S9 for release). The press snapshot also reads the process mark, which the sink
  requires (S5).

**Files.** `Core/AutoTypeShortcuts.swift`, `Core/AutoTypeShortcutsModel.swift` (the page's
rules, tested on the harness), `App/MacAutoTypeHotKeys.swift` (on the portability allow list),
`App/AutoTypeShortcutsPage.swift` (the Shortcuts view moved out of `#if DEBUG`, with the Debug
mock's sidebar and stand-in state kept inside it), `App/AutoTypeHotKeyProbe.swift`.

**Gates.** Tests for validation, clashes and reset. Debug probe `-AutoTypeHotKeyProbe`: the
mock registers the default chord, mac01 sends it with a posted Command-Control-Option-V
from a second process (or kayg presses it), and the probe prints the snapshot and the card
open time. Also: registering a chord held by another app reports the error. Screenshots of
the page, light and dark. As built: `scripts/macos-autotype-type-probe hotkey [send|press]`;
`send` needs the post-events grant (owner question 10), `press` needs a person; the card open
time waits for S8, which opens the card on the press.

**Reviewer proves it** from the probe output and the shots.

### S7. Secure input, lock and failures

**Scope.** Every way a run fails, said plainly, typing nothing more.

- Before the run, and before each guarded group **after** S2's settle (rule 5) has confirmed
  the new field, so the check sees the state of the field that will receive the value:
  `IsSecureEventInputEnabled()`. Because
  `postToPid` cannot report a dropped key, **the policy is fixed by the probe below, never
  decided at run time from the sink**:
  - **Default until the probe has run on macOS 26: fail closed.** Whenever Secure Event Input is
    on, the run types nothing more and shows one message in two forms: before the first key,
    "secure typing is on, so nothing was typed; use AutoFill"; after some keys, one of three
    sentences by the kind of guarded field that refused, taken from S1's classification of the
    step: "secure typing is on, so typing stopped before the password; use AutoFill", "… before
    the one-time code; …" or "… before a protected field; …" (a custom field is never named,
    because its name is vault data); a test covers each sentence. It applies whatever the target and whoever holds it (the holder's pid is an untrusted
    hint, so the message never claims which app it is).
  - If probe (a) shows posted keys **do** arrive in a secure field that holds it, the rule is
    relaxed to exactly the measured cases (rows a, b and an opted-out opaque target, each by
    its own probe row), in a separate reviewed commit that quotes the probe output. The
    relaxation is keyed to the **macOS major version it was measured on**; on any other
    version the run fails closed again until the probe is re-run.
- **Our app never calls `EnableSecureEventInput`.** A test greps the source for it.
- Screen locked, session switched, asleep: refuse, and wipe on the event. S4's
  `AutoTypeSession.end` only revokes the run's lender, so keys that read no value (Tab,
  literal text, Enter) would go out until the run's next check; S7 adds a stop hook to `end`
  that the run checks before every key.
- Permission missing or revoked mid-run: stop.
- **Code identity re-checked per guarded group** (moved here from S5, whose per-key process mark
  misses a re-exec of the same path after the file was replaced): before each guarded group,
  after the settle, the run re-resolves the pinned pid's code identity through a Core protocol
  and stops with its own reason when it differs from the press's identity or cannot be
  resolved. Tests: equal identity types on; a changed or unresolvable identity stops before the
  group's first key; the re-check runs once per group, not per key.
  **A press with no checked identity** (unsigned, ad hoc, bare program, interpreter, or an empty
  signing id or Team ID) has nothing to compare: a replaced program re-exec'd at the same path
  reads the same `.none(...)`. Default (owner question 12): when the sequence names a password,
  code or protected field, such a press types nothing at all, so no form is left half filled
  ("This app's signature can't be checked, so nothing was typed."); a field only the lender
  marks protected is refused at its own group. A sequence of plain fields still types.
- Every stop, and the success note of the paper's section 1 step 7 ("Typed into *app*"), shows
  one line in a **transient non-activating status panel**. A run that hit any stop never shows
  the success note, only its stop line; a test checks it. The app name in the success note
  comes from the press snapshot and is a display hint only, never logged; a test checks it. The
  card has already closed when typing starts, so the line cannot live in
  the card. It reuses `AutoTypePanel`'s floating chrome, never takes key focus, never uses
  Notification Center and is never logged.

- As built: the run takes `AutoTypeRunGuards`, a required set of closures (secure input, the
  session's `live` hook, the permission, the code identity), so no starter forgets one.
  Secure input is checked before the first key and in each guarded group after the settle;
  `live` (`AutoTypeSession.runIsLive` with the run's lender) before every key; the permission
  before the first key, at every step and again after each settle; the identity once per guarded
  group. The session, permission and secure-input checks run before the preflight, so a run
  about to refuse lends no value. New stop reasons: `secureInput(kind?)`, `ended`,
  `permissionLost`, `identityChanged`, `unverifiedTarget(kind)`.
  `AutoTypeOutcome` gives the one line. The status panel is a titled non-activating panel that
  refuses key and main, uses the card's glass with its buttons hidden, ignores the mouse,
  keeps `sharingType = .none` and closes after 4 s. Both panels share one chrome helper
  (`useAutoTypeFloatingChrome`). A source test fails on any `print`, `dump`, `NSLog`, `os_log`,
  `Logger` or stderr write outside `#if DEBUG` in an auto-type file.

**Files.** `Core/AutoTypeFailure.swift`, `App/MacAutoTypeSecureInput.swift`,
`App/MacAutoTypeStatus.swift` (each on the portability allow list where it imports AppKit),
`App/AutoTypeSecureInputProbe.swift` (Debug).

**Gates.** Tests for each stop, and for the fail-closed default under Secure Event Input with a
secure field, a visible field and an opted-out opaque target. A Debug shot of the status panel
with a stop line and with the success note, light and dark. Debug probe `-AutoTypeSecureInputProbe` on mac01, which
answers the paper's open measurements: (a) with the stage's `NSSecureTextField` focused, do
Unicode and key-code events posted with `postToPid` arrive; (b) the same with Terminal's
Secure Keyboard Entry on in a background window; (c) does the S6 hot key fire in both; (d) for
owner question 4 only, does an AX value write reach the stage's secure field and fire its
change notification. Each row prints yes or no with the macOS version. As built: `scripts/macos-autotype-type-probe secure [unicode|keycode|axwrite]` runs rows
(a) and (d) against the stage's focused secure field and prints `secure-arrived`; rows (b) and
(c) are by hand with the steps in the script; `status [typed|stop] [light|dark]` shows the
panel for the shots (the shot's panel alone is capturable, `.readOnly`). Rows (a), (b) and (d) need the owner's grant (question 10).

**Reviewer proves it** from the probe's yes or no table on the issue. If (a) is no, the
fail-closed default above, with its two message forms, is the shipped behaviour.

### S8. End to end on mac01 (Debug, fake vault)

**Scope.** One probe that runs the whole path: the hot key, the card from `LiveAutoTypeSource`
over the fake vault, a pick, `{USERNAME}{TAB}{PASSWORD}{ENTER}` into a stage login form in a
second process, and the read-back.

**Which positive run S8 expects depends on S7.** A focused `NSSecureTextField` turns Secure
Event Input on, and S7 fails closed on it until its probe says otherwise. So: if S7's probe
row (a) is yes and its relax commit has landed, the positive run types the whole login; if (a)
is no, the positive run is "the user name is typed, the password group refuses with the
secure-typing message, and the report says what was typed". Both branches are written into the
probe, and which one passes is read at run time from S7's per-version policy (the same code the
product runs), never loosened inside S8.

**Wiring S7 left to S8.** S7's pieces are not yet called by product code: S8 builds the run
with `MacAutoTypeSecureInput.guards(live: { session.runIsLive(lender) })`, calls
`session.runStarted(lender)` before the first key and shows `MacAutoTypeStatus` with the
outcome. A test drives the starter with a fake session and proves an `end` mid-run stops the
next key, so the live hook is wired and not a constant.

**Gates.** `-AutoTypeEndToEndProbe` prints each stage with times: press to card, card to first
key, first to last key, and the received text matched against the vector. Negative runs:
focus moved during the card (the stage steals focus on a timer), a modifier held, a visible
text field as the password target, secure input held by another process. Each must type
nothing more. In the (a)-yes branch the positive run shows the success note; in the (a)-no
branch it shows the secure-typing stop line and never the success note. A clipboard watcher in the stage reports no change across all runs. A run of
`leaks` or a memory read of the mock after the run finds no copy of the fake password
outside the system's event queue (paper section 7, the accepted limit).

- As built: `Core/AutoTypeRunStarter.swift` is the only place a pick becomes a run. It checks
  the session's epoch from the press (a lock or sleep since then, even one queued after the
  pick, types nothing and wipes), registers the lender, builds the guards around
  `session.runIsLive(lender)`, refuses without a sink, then calls `runEnded` and `wipeNow` and
  shows one line. The run's title check holds the press's exact title until S9 carries the
  matched rule. `App/MacAutoTypeController.swift` joins the press snapshot, the card over the
  vault, the session and the starter, with the press-time mark, the text route and no
  opaque opt-out until S9. Release builds make no controller. `AutoTypeSecureInputPolicy` is
  the one secure-input switch, read by the run and the probe.
- The probe is `scripts/macos-autotype-type-probe e2e positive|steal|held|visible`. It prints
  press to snapshot, snapshot to card, card to pick, pick to first key and first key to end,
  runs `leaks`, and the stage reports whether the clipboard changed. Because of owner question
  12, a password into the ad hoc Debug stage is refused before any key, so `positive` and
  `visible` (and S5's `run`) need the build signed with a Developer ID (owner question 13);
  against an unverified stage they stop with `reason=unverified-target`. Secure input held by
  another process and the memory search for a leftover password copy are by hand at mac01.

**Reviewer proves it** from the probe log, a screen recording of one run and the shots on the
issue.

### S9. The real vault (waits for Secrets)

**Scope.** Put the real Secrets code behind `AutoTypeVault`, and Touch ID behind the gate.

- The real preset store's own tests land here: the file in its backup-excluded directory,
  never `UserDefaults`, and a missing, corrupt or unreadable file meaning Careful.
- Needs first: `jsec-ios-autofill` (`SecretsVaults`) landed, a Mac `SecretsVaultSource`
  transport, the per-device preset store in the Mac app (the real `AutoTypePresetStore`), and the Keychain wiring for the device key
  and `DeviceLocalSeal` (presets paper). **Not started in a job without those.**
- The FFI read must not go through a Swift `String`: `reveal_field` returns `String` today,
  which cannot be wiped (its own module comment says so), and **any UniFFI return copies
  through a `RustBuffer` and the Swift heap**. So the value read is a plain C-ABI function
  (`#[no_mangle] extern "C"`, its own header added to the `module.modulemap` that
  `scripts/macos-app-bundle` writes, the way `NativeTerminal.h` is added today) that takes the
  `SecretsVaults` handle, the ids and a caller-owned pointer and capacity (the S3 buffer),
  writes UTF-16 there, and zeroizes its own copy. A value longer than the capacity returns a
  "too long" code and writes nothing, never a partial value. The handle is the `UInt64` from the
  UniFFI 0.33.0 object's `uniffiCloneHandle()`; the C function takes it as a `u64`, and the Rust
  side takes back and releases that reference on every return path; a test checks the reference
  count does not grow over many reads.
- **The one-time code is computed in Rust.** `reveal_field` and `field_value` return a field's
  stored value, which for an `otp` field is the **seed**, and there is no code generator in
  `vault_client.rs` today. This slice adds one, using only crates already in `Cargo.lock`
  (`hmac`, `sha1`, `sha2`, and `data-encoding` for base32); any new crate goes to the owner
  first. An `otp` value is parsed as an `otpauth://totp/` URI or a bare base32 seed. Accepted:
  SHA1, SHA256 or SHA512 (SHA1 when absent), 6 to 8 digits (6 when absent), a period of 15 to
  120 seconds (30 when absent), and base32 case-insensitive with padding optional, spaces
  stripped, and non-zero trailing bits refused (the `data-encoding` default). A seed under 80
  bits, the empty seed included, is refused: an HMAC with an empty key still gives six digits,
  and typing a wrong code is worse than saying the entry is broken. Anything else (HOTP, another
  algorithm, digit count or period, a character outside base32) is refused with a plain
  message, never guessed. `hmac` 0.13 uses `digest` 0.11, so the generator uses `sha1` 0.11.
  The decoded seed is held in `Zeroizing<Vec<u8>>`; `hmac`, `sha1` and `sha2` each have their
  own `zeroize` feature on (the keyed hash state is derived from the seed and wiped only by the
  hash crate's feature): S9 adds `sha1 = { version = "0.11", features = ["zeroize"] }` to the
  workspace `Cargo.toml` (a feature on a crate already locked, not a new crate) and relies on
  `sha2`'s existing one, and a compile-time check (a `ZeroizeOnDrop` bound on the SHA1, SHA256
  and SHA512 core types the generator uses) fails the build if a feature is lost. The digest and
  the code are zeroized before return; a review check confirms no
  plain `Vec` or `String` of the seed exists in the generator. These bounds are a default to confirm (owner question 8). The C-ABI read, asked for an `otp` field,
  writes **only the computed code**; the seed is never readable through it. Tests on both
  sides: an `otp` field gives six to eight digits and never the seed text. A test checks nothing on the Swift side holds
  a `String` or `Data` of a value.
- `OpenVault` exposes the auto-type fields (entry sequence, associations, group default) and
  wipes them in `wipe_plain_values`, which the paper lists as a build item.
- `MarkKey` is derived **inside `SecretsVaults` in Rust** at unlock and wiped on `lock`, because
  the account key never leaves it; the HMAC marks are computed and checked there behind the S4
  mark-store protocol, and Swift only stores and passes the digests.

**Gates.** Rust: `cargo test -p infraternal-plugin-secrets` and `-p infraternal-client-ffi` on
build-std (never on hd01). Swift: the S8 probe re-run with a test vault opened through the FFI.

## Security review points (for every slice reviewer)

1. **No secret in logs, argv, crash reports or view state.** No `print`, `os_log`, `Logger` or
   `NSLog` in any auto-type file takes a value, a title, an app name or a search string; probes
   print only fixed test vectors and their match result. Launch arguments carry flags, never
   values. The card holds ids, never values (the paper's invariant; the S4 `Mirror` test).
2. **Memory.** Values live only in the S3 buffer, read per group, wiped on send, stop, lock,
   sleep and switch. No `String`, `Data` or `NSString` of a value, including in the FFI (S9).
   Core dumps off. Library validation stays on. Accepted: the copies in the system's event
   queue.
3. **The target is confirmed by code identity, not a name.** Trust, preselection and the
   opaque-field opt-out key on `CodeIdentity` (`apple:` or `team:`), resolved for the pinned
   pid at the press. A target with no usable identity is always unverified, never trusted, never
   opted out. The pid is pinned for the run; a pid that exits mid-run stops it (pid reuse).
4. **What a malicious frontmost app can do.** It can set any window title, so titles are hints
   only. It can show a secure field and then move focus, so the per-key focus checks and the
   two-phase settle apply. It can hold Secure Event Input to block us (S7 says so). It can
   steal focus between a check and a key: a one-key gap, accepted in the paper. It can read
   what we type into it, which is the point of typing, so the card and the pick are the
   confirmation. A same-user app with Accessibility can post keys too, or read the AX tree:
   accepted, as in the paper's threat table.
5. **The card's own window** keeps `sharingType = .none`. On macOS 15 and later that is a
   window-server flag that ScreenCaptureKit recorders ignore (found on jat-card, #888), so it
   is best effort, and the card never shows a value anyway.
6. **The clipboard is never used.** Not as a fallback. Every probe in S5 to S8 runs a clipboard
   watcher (`NSPasteboard.changeCount` before and after).
7. **The sequence parser handles untrusted text** (imported vaults): fixed grammar, no regular
   expressions, caps, generated-input tests (S1).
8. **The shortcut sees only its chord.** No event tap and no global key monitor anywhere in
   the app (a test greps for `CGEvent.tapCreate` and `addGlobalMonitorForEvents`).

## Owner questions for kayg

Plain words. Each has the default that ships until kayg answers, marked as a default in code.
None blocks a slice.

1. **The default shortcut.** Control-Option-Command-V (the default now; in no Apple list that
   was read) or Control-Command-V (your first idea; it is Terminal's "paste escaped text"), or
   no default until you set one?
2. **Which modifiers a shortcut must have.** Command or Control in every shortcut (the default
   now; macOS 15.0 refused Option-only chords and reports say Option chords stop while a
   password field is focused), or also allow Option alone as the paper says?
3. **When to ask for the Accessibility permission.** When you first turn auto-type on (the
   default now), or during the app's setup with the other permissions?
4. **When a field blocks typed keys.** Stop and say "use AutoFill" (the default now), or also
   try setting the value directly through Accessibility, which may not trigger a web page's
   own checks and cannot press Tab or Enter? (S7 measures whether it is needed at all.)
5. **Paste as a last resort.** The issue says the clipboard is never used, and that stays
   unless you change it. Do you want paste kept out entirely, or listed as an option you could
   turn on later per app?
6. **The sequence limits.** 1 024 characters, 256 steps, 10 seconds for one pause and 30 seconds
   for all pauses together (the defaults now), or other numbers?
7. **Accent keys in key-press mode.** When an entry types by key presses (for apps that ignore
   typed text), refuse a character that needs an accent key first (the default now), or type
   the accent key and then Space as the paper says, which can combine with the next character
   if the layout changes?
8. **One-time codes.** When auto-type types a one-time code, accept SHA1, SHA256 or SHA512, 6 to
   8 digits, a 15 to 120 second period and a seed of at least 80 bits, and refuse anything else (the default now), or only
   SHA1 with 6 digits, or wider bounds?
9. **Typing + ^ % # ~ as text.** The sequence language gives these characters a meaning, so a
   sequence can't type them as plain text. Keep refusing them in sequences (the default now;
   field values still type them), or add names such as `{PLUS}` and `{TILDE}` for them?
10. **The mac01 key-arrival probe (yes/no).** Posting keys into another app needs the
   Accessibility permission on mac01, which is not widened without the owner. Suggested scope:
   grant it to the Debug mock only (`~/Library/Caches/infraternal-autotype-type-probe/InfraternalMock.app`,
   bundle `kayg.infraternal.mac.mock`, ad hoc signed, so a rebuild drops the grant), run
   `scripts/macos-autotype-type-probe run` and `front`, then `revoke`. Default until answered:
   no grant, and the stack does not land.
11. **Naming the app a shortcut clashes with (yes/no).** The Shortcuts page warns on
   Control-Command-V with "Often used by other apps for Paste escaped text" (the default now),
   because code may name another product only where it integrates with it. If yes, the line
   names the app and the exception is written into CLAUDE.md.
12. **Passwords and codes into an app with no checkable signature.** Type nothing at all when
   the sequence has one (the default now, so no form is left half filled), or type the user name
   first and stop before the password, or type on when two unverified readings are equal,
   accepting that a program swapped on disk at the same path looks unchanged?
13. **Signing the mac01 probe build.** Stay ad hoc (the default now; then only plain-field
   typing, `e2e steal` and `e2e held` prove anything on mac01), or sign the probe build with a
   Developer ID (`INFRATERNAL_PROBE_SIGN_IDENTITY`), so the password path can be probed?

## Sources

- Apple, [`addGlobalMonitorForEvents(matching:handler:)`](https://developer.apple.com/documentation/appkit/nsevent/addglobalmonitorforevents(matching:handler:)),
  [`keyboardSetUnicodeString`](https://developer.apple.com/documentation/coregraphics/cgevent/keyboardsetunicodestring(stringlength:unicodestring:)),
  [`postToPid(_:)`](https://developer.apple.com/documentation/coregraphics/cgevent/posttopid(_:)),
  [Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime), read 2026-12-11.
- Apple, Technical Note TN2150 "Using Secure Event Input Fairly", 2007,
  [archived copy](https://leopard-adc.pepas.com/technotes/tn2007/tn2150.html), read 2026-12-11.
- Apple frameworks engineer on `RegisterEventHotKey` in macOS 15, quoted in
  [KeyboardShortcuts issue 176](https://github.com/sindresorhus/KeyboardShortcuts/issues/176)
  (with the 15.2 change) and [Eternal Storms](https://blog.eternalstorms.at/2024/09/23/keyboard-shortcuts-using-option-and-or-shift-modifiers-only-no-longer-allowed-on-macos-sequoia/).
- Posting and listening privileges, quoting `CGEvent.h` and Apple DTS:
  [NoSleepLab note](https://nosleeplab.com/notes/cgeventtap-intercept-cmd-q-repost-without-loop);
  [`cgevents` crate docs](https://docs.rs/cgevents/latest/cgevents/) (the 20 unit cap and silent
  drops); [Stack Overflow 61847744](https://stackoverflow.com/questions/61847744/can-an-app-in-the-mac-app-store-ever-get-accessibility-permission).
- Secure input holder: [alexwlchan](https://alexwlchan.net/2021/secure-input/),
  [openlogi-hook](https://docs.rs/crate/openlogi-hook/latest/source/src/macos/secure_input.rs).
- AX value writes: [macos-use.dev](https://macos-use.dev/alternative/applescript-vs-accessibility-api)
  (third-party claim), [trycua/cua #8085](https://github.com/trycua/cua/pull/8085),
  [WebKit bug 241613](https://bugs.webkit.org/show_bug.cgi?id=241613).
- Layouts: Stack Overflow [18408565](https://stackoverflow.com/questions/18408565/map-nsevent-keycode-to-virtual-key-code)
  and [8263618](https://stackoverflow.com/questions/8263618/convert-virtual-keycode-to-unicode-string).
- In the repo: `scripts/macos-app-bundle`, `scripts/release/macos-sign-staged`,
  `scripts/release/macos-console-entitlements`, `scripts/macos-app-test`,
  `crates/plugins/desktop/native/Input.swift`, and on `jsec-ios-autofill`
  `crates/infraternal-client-ffi/src/secrets.rs`.
