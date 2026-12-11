# Secrets auto-type: a shortcut that types your login into the window in front of you

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Design proposal for #888, part of #830, 2026-12-11, ninth round (after Neon's
strict reviews r1, findings 1 to 17, r2, findings 1 to 12, r3, findings 1 to 8,
r4, findings 1 to 6, r5, findings 1 to 6, r6, four design items and four build
items, r7, four minor findings, and r8 and r9, which tightened the card, the one rule
store, the app identity and the preselection rule). **Nothing here is built.** macOS is first. **Linux is later**: there is no Linux
interface now, so the Linux text is kept as the plan of record. Only the items
under "kayg's answers" in section 6 are decided; every other section is a
proposal. kayg picks, then a build job follows.
This paper chooses no library: candidates are measured and the choice goes to
kayg (question 3).

Read first: `secrets-unlock-presets.md` (the three presets, the holds, the
clocks, and kayg's answers of 2026-12-11; it lives on the `jsec-presets` branch
until it lands), D432 (memory locking), D436 (the server and file server run
without privilege), D491 and `untrusted-server.md` (the server is untrusted),
`secrets-agents-cli-grill.md` row 16 (auto-type is "a separate mode" from
AutoFill and needs its own grill), and `docs/design/TASTE.md`.

## What kayg asked for

kayg, 2026-12-11: "we need to support both MacOS auto-fill and the keepassXC
like auto-type. auto-type is actually the feature i am most excited about with
infraternal."

The shape, as the request describes it:

- A global shortcut types an entry's user name, Tab, password and Enter into
  the window that has focus.
- Each entry can have its own key sequence, with placeholders for fields,
  delays and special keys.
- The focused window's title and app pick the entry, and when several entries
  match, it asks.
- macOS first. Linux under X11 and under Wayland later (kayg: there is no Linux
  interface yet). Windows later.

## What was checked, and what was not

This paper was written from the code and from public documentation. Three
things matter for how far to trust it:

- **Code facts** (checked at `origin/dev` 666a9e223d unless a branch is named):
  - The infraternal Mac app (`apps/macos`) is a SwiftUI app with no Secrets screen yet.
    There is no AutoFill or auto-type code in it.
  - It bundles `InfraternalCaptureHelper.app`, which already holds the
    Accessibility and Screen Recording grants for sharing and controlling an
    app window (`apps/macos/Core/Permissions.swift`,
    `crates/plugins/desktop/native/Permissions.swift`). Its remote-control code
    (`crates/plugins/desktop/native/Input.swift`) already shows three patterns
    this paper reuses: a private event source (`CGEventSource(.privateState)`,
    line 65), delivery to one process (`postToPid`, line 145), and one Unicode
    scalar per event pair (lines 210 to 217).
  - There is **no Linux desktop app and no tray app**. On Linux there is the
    infraternal agent (a daemon), the CLI, the browser extension and the web
    app.
  - The CLI has only `secrets.proxy.*` actions. Nothing outside a browser opens
    a vault today.
  - The vault code (`crates/plugins/secrets`) counts KDBX auto-type fields (an
    entry's `autotype` with its associations, and a group's
    `default_autotype_sequence`) in `kdbx/trim.rs` (lines 425 and 463 to 487).
    Two gaps, both found by the review: an association holds only a **window
    pattern and a sequence, with no app field and no id**, and the opened-vault type
    `OpenVault` (`vault_client.rs`, read on `origin/jsec-ios-autofill`, not yet
    on dev) neither exposes the auto-type fields nor wipes them in
    `wipe_plain_values`, which clears only item strings, custom data, group
    names and the vault's name and description. The KDBX library leaves plain
    strings unwiped. Whether our pinned `keepass-rs` fork reads and writes the
    associations round trip is **not verified**.
- **Web facts** (sources at the end): the portal behaviour on Wayland, and what
  KeePassXC says about its own Wayland support.
- **Not verified**: anything marked "measure" below. It needs a real device.
  Facts that come only from the review (the libei 1.6 text interface, the X11
  client-id query, the secret-store security model, the XWayland input bridge)
  are marked "per the review" and are measured by the build job. Where a claim
  comes from one third-party report it says so.

## 1. What auto-type is

### The flow, end to end

1. A person is looking at a login form in some window and presses the global
   shortcut.
2. The process that owns the shortcut wakes up. It refuses if the screen is
   locked, the session is switched away or the device is asleep. It then waits
   until the **physical modifier keys of the shortcut are released**, because a
   typed key that arrives while Command or Control is still down fires a
   shortcut such as Command+Q instead of a letter. On macOS, X11 and Windows
   the app polls the modifier state. **Wayland has no such poll**, so there the
   app waits for the Global Shortcuts portal's `Deactivated` signal, with a
   short cap (section 3). It **writes down the
   target**: the app (its executable identity, not a claimed name), the **window
   itself as an immutable handle** (the accessibility element on macOS, compared
   with the public `CFEqual`, the XID on X11, the `HWND` on Windows) with the
   process id, and the title as the window's own claim, where the platform lets
   it see them. On macOS it **also captures the focused element** inside that
   window (`kAXFocusedUIElementAttribute`) and its role and subrole. **The window and
   the process id are pinned for the whole run.** The focused element is
   pinned only until the sequence itself moves focus: the default sequence's
   Tab moves focus on purpose (see step 6).
3. The Secrets part of the infraternal Mac app is unlocked, or it asks (see "Does a
   press ask?" below). The unlock comes **before** matching: matching needs the opened vault, and the
   app keeps **no list of titles, URLs or app rules in plain form while locked**.
4. It asks the opened vault which entries match the target, then **opens the
   chooser card on every press, in every preset** (see "The press: a glass
   card" below). It is a native panel that **keeps the target app frontmost,
   takes key-window focus only for the card's own keys, and gives focus back when
   it closes** (step 5 re-checks that). The best match is listed first. A row is
   preselected **only under the one rule in "The press" below**, and otherwise
   nothing is. Nothing types until the person picks. The card lists entries by
   name, never passwords.
5. It checks the target is still the window the person pressed in, using the
   window handle and the process id, **and on macOS that the focused element is
   still the one captured at the press** (step 2). This runs again after the
   unlock prompt or the chooser closes, because focus returns asynchronously,
   and **before the first key**. If any of them differ, for example focus moved
   to the address bar or a search box while Touch ID was open, it stops, types
   nothing and says why. **Right before the first key after the card closes, it
   polls until every physical modifier (Command, Control, Option, Shift) is
   released**, within a short cap, because the person's finger may still be on
   the keys they pressed to pick. If any is still held when the cap ends, it
   types nothing and says so.
6. It turns the entry's key sequence into key events and sends them, **one
   Unicode character per event** (a surrogate pair counts as one), **re-checking
   the window handle and process id before every key inside a secret
   placeholder**, and between groups of keys elsewhere, where the platform
   allows it. **Between groups** it also re-reads the title and checks it still
   matches the rule's pattern (or, where the extension verified the tab's
   origin, that the origin is unchanged). **After a focus-advancing key that comes before a
   secret placeholder** (`{TAB}`, Shift+`{TAB}`, or `{ENTER}` followed by a
   `{DELAY}`; not after arrow keys) on macOS, it **waits for focus to settle**
   in two phases, because the key is posted asynchronously and a read straight
   after it can still see the old field. Phase one **polls until the focused
   element differs from the one before the key**. Phase two **requires two
   spaced reads to agree on that new element**. Both run within a cap that the
   build job measures (section 7). If focus stayed where it was (a page that
   keeps focus in the user name field), or the cap ends first, the run stops.
   That settled element is then captured afresh and compared before **every
   key inside the next secret placeholder**. So
   `{USERNAME}{TAB}{PASSWORD}{ENTER}` works: Tab moves focus on purpose, the
   password placeholder starts from the new field, and any focus change inside
   the placeholder, or one before its first key that the sequence did not cause,
   stops the run.
   **A secret goes only into a secure field.** Right before any **secret field**
   (`{PASSWORD}` or a custom field marked protected, including the password-only
   shortcut and a single-field pick) the app re-reads the focused element and
   classifies it by **role and subrole**:
   1. The role is `AXTextField` **and** the subrole is `AXSecureTextField`:
      allowed.
   2. A visible text-input role or subrole (`AXTextField`, `AXSearchField`,
      `AXComboBox` and similar) **without** the secure subrole: **always refused**,
      and never eligible for the opt-out.
   3. Opaque or not a field (the focused element is unavailable, a terminal's
      `AXTextArea`, `AXWindow`, `AXGroup`, `AXUnknown`): **refused by default**.
      It is allowed only with a **local opt-out scoped to an app, or to an entry
      and an app**, never to a bare entry. Terminals, virtual machines and
      remote desktop windows need it, and they are exempt from the "must differ"
      focus rule only under that same opt-out. The opt-out is local device
      state, never synced or imported (section 4). The build job measures which
      apps fall in which class, including Chromium and Electron with
      `AXManualAccessibility` (section 7).

   **A computed one-time code is not a secret field for this rule.** It may go
   into a visible `AXTextField`, because two-factor inputs are rarely secure
   fields. It still comes from the locked, wiped buffer, and the per-key focus
   re-check applies to it as to any secret.

   **Stated limit:** inside a browser, a hostile page on an approved origin can
   show a password field, or flip `type="text"` after the capture, so the
   focused-element, role and subrole checks do not make browsers safe. For browsers
   the extension's fill or AutoFill is the real boundary, and a switch of tab,
   pane or canvas that keeps the window and the focused element is not seen (an
   accepted limit, section 3).
7. It wipes the typed copy of the secret from its own memory the moment the
   last key is sent, and shows a one-line note ("Typed into Safari").

Default sequence: user name, Tab, password, Enter. Nothing ever goes through
the clipboard.

### The press: a glass card (macOS)

kayg's answer 3 sets the shape, and kayg's review of the first mockup
(2026-12-11, below) refines it. A press opens **one native macOS card**, drawn
with the system glass material, as the content of a **small window with its
close button** and **wider than tall, in two columns**, in a **non-activating
panel**. The window's close button sits in the card's own header row. Under the
header the content lies on the system's regular material, so the page behind
shows as colour but never as legible text. The card is always placed inside the
visible part of one screen: on a small screen its columns narrow, and on one too
narrow for two columns it folds into one, the selected entry's rows taking the
list's place. The target app
stays frontmost, the card takes key-window focus only for its own keys (arrows,
Tab, Return, Escape, search typing) and **returns focus to the target when it
closes**, which step 5 re-checks. Typing starts only when the person picks a row.

- **Top of the card.** The target's app name and window title, **where they are
  readable**. Where the platform or the missing Accessibility grant hides the
  title, the title is left out and only what is known is shown. The title is
  the window's own claim and is labelled as such ("the window says").
- **Entries.** In the left column, the matching entries by icon, name and user
  name, **never a password**. An entry linked to this window or tab by an association rule
  (section 4), or otherwise the best match, is listed **first**. **One rule
  decides preselection, everywhere in this paper:** only **a reviewed
  extension-verified tab rule (or an extension-verified match on the entry's own
  URL), or a rule that is both locally trusted and reviewed**, is preselected for
  Return, and **only when exactly one entry or row qualifies**. On a tie nothing
  is preselected. An unreviewed imported `tab_origin` rule is listed low and never
  preselected. An **unverified title match** is listed
  at the top marked "title only, unverified" with **no row preselected**. An
  **unreviewed imported or shared rule** is listed low and never preselected.
  Return on a preselected entry types its default sequence; a qualifying rule
  bound to one field preselects that field's row instead.
- **The right column shows the entry's rows.** It lists what the selected entry
  can type as **key and value rows**: its sequences, the default first, and its
  fields (user name, password, URL, named fields, the one-time code). The
  person picks **exactly what to type**: one field, or a whole sequence. Up and
  Down move inside a column, Right or Tab goes from an entry to its rows, Left
  or Shift-Tab goes back, Return types the highlighted entry or row, Escape
  cancels.
- **Header actions.** The header ends in icons: associate this window (section
  4), open the selected entry in the Secrets app, and the Shortcuts settings.
  None of them types.
- **Values stay masked.** The card shows field names and masked values, never a
  secret in clear. **The default is no reveal in the card** (a default to
  confirm with kayg, section 6).

**What the card never holds, and what it shows.** These are invariants, tested in
section 7:

- **No secret in view state.** Passwords, protected custom fields, one-time-code
  seeds, computed codes and the literal text of a sequence are **never loaded into
  SwiftUI view state while the card is open**. The card holds only references
  (ids), and the value is read into the locked buffer at the moment of typing.
- **Shown instead:** field names, **fixed-length mask dots** (the same count for
  every secret, so the length does not leak), and sequence **names** or
  field-kind summaries ("user name, Tab, password, Enter"), never literal text.
- **Accessibility.** No secret value, length, code or literal appears in an
  accessibility label, value or hint. A secret row reads "Password, hidden".
- **No capture.** The live card panel sets `NSWindow.sharingType = .none`, a
  best-effort barrier against screen capture and sharing. **Only the mock built
  behind the preview flag, with fake data, may skip it.**
- **No logs.** Nothing from the card is logged: the search input, the title, the
  app name or any value.
- **A code seed is never revealable**, in any case, even if a reveal option is
  later added for other fields.
- **Every press shows the card, in every preset, and typing always needs a
  pick.** A rule, a trusted mark or a verified tab origin only **moves an entry
  to the top and, under the preselection rule above, preselects it**. None of
  them types without the card, and no preset skips it. What a preset changes is
  below.

**Picking one field keeps every safety rule.** A single field is typed as a
one-field sequence, so the rules of step 6 apply unchanged:

- A **secret field** is the password and any custom field marked protected. It
  types **only into a class 1 (secure) target**, under the same role and subrole
  re-read right before it. A **visible text field never receives a secret
  field**: the run stops and says why. An opaque target needs the same scoped
  opt-out as for any secret field (`{PASSWORD}` or a protected custom field).
- A non-secret field (user name, URL, a named field not marked protected) may
  go into a visible text field.
- **One-time-code seeds never leave.** Only the computed code can be typed, as
  in any sequence, and a code is never shown in the card. **A computed code may go
  into a visible `AXTextField`** (two-factor inputs are rarely secure fields), and
  it still uses the locked, wiped buffer and the per-key focus re-check.
- The window and process id pinning, the focused element capture at the press,
  the check before the first key and the title or origin re-check between groups
  all still apply.

A native SwiftUI mockup of the card is being built in `apps/macos` behind a
preview flag (#888). Its screenshots go on the issue, and the owner judges the
look from them.

### Does a press ask for the passkey or Touch ID?

Auto-type is a fill, so it follows the presets and adds no new hold. The preset
is **per device (D503)**: each device keeps its own, nothing about presets syncs,
and there is no key for one. Auto-type follows **the device's own preset**. A
device loosens its preset only after its own confirmation, as for every other
fill. The browser extension, which backs the Linux path (a) in section 5, has
its own preset too, and it changes only by a local change in the extension.
Auto-type on Linux under (a) therefore never gets looser than the extension's
own preset, whatever the server says. **Said plainly:** a stolen laptop's
extension cannot be tightened from another device. Re-pairing is not a remote
answer, because it only updates a device you still have. The remote answer is
ending the extension's sign-in (D502 hard end), and that does not clear a hold
or a vault the device has already cached. What stays
**per device** besides the preset is the shortcut and the auto-type on/off
switch (see "Rejected so far"). The press **counts as a use**, so it slides the
Secrets app's lock clock like any other use.

Two rules come before the preset table, and a preset can never relax them:

- **A vault with "Ask every time" on** asks on every press, in Relaxed and
  Balanced too, exactly as a fill in the extension does.
- **A vault with a second password** is gated by a **fixed** clock (the presets
  paper's clock C: 15 minutes after typing it in Relaxed, 5 in Balanced, never
  kept in Careful). A press **never slides it**, and **Touch ID or the passkey
  never replaces typing the second password**. When that clock ends, the app
  closes that vault at once and the next press types the password again, while
  ordinary vaults stay open.

| | Relaxed | Balanced | Careful |
|---|---|---|---|
| Secrets app already unlocked, ordinary vault | Opens the card at once. | Opens the card at once. | Asks Touch ID (or the passkey) **every press**, then opens the card. |
| Secrets app locked | Asks Touch ID or the passkey first, then opens the card. | Same. | Same. |
| Vault with "Ask every time", or with a second password whose clock ended | Asks, as above, then the card. | Asks, then the card. | Asks, then the card. |
| App closes after | 60 minutes without use | 15 minutes without use | 2 minutes without use |

**What each preset now changes.** Careful adds Touch ID (or the passkey) on every
press. **Relaxed and Balanced differ only in their hold clocks** (the app's close
time above, and the second-password clock): the card, and a pick on it, behave
the same in both. The card itself is the confirmation, so no preset has a
separate "type at once" mode and none has a second "wait for one key" step.

The presets paper says the prompt for a type names the target ("Type your
password into Safari for github.com") in every preset. The card does that: it
shows the app and, where readable, the window title above the choices.

**A trusted rule and the preset are two separate questions.** The preset decides
whether a press asks for Touch ID first (Careful) or whether an app that closed
asks to unlock. A **trusted rule** only removes the "title only, unverified" mark
on a title match in the card (section 3), and a rule that is **both trusted and
reviewed** is preselected (nothing else is, apart from an extension-verified tab
rule). A trusted rule never skips the card, never skips Careful's Touch ID, and a
vault that asks every time still asks.

A mark that says "reviewed" or "trusted" is **local device state only**. It is
never written into the vault, never imported, never synced and never shared (the
vault file and its sync are exactly what a hostile server or a collaborator can
edit). Section 4 says how it is keyed.

**A silent key proves no one is present.** So no key kept without a person's
touch (a desktop secret store, a stored device key) may ever open a locked app
or back a vault that asks every time. This paper has no such key (see
"Rejected so far").

When the unlock prompt appears, it must not move focus: Touch ID uses the
system sheet, the passkey prompt is a system window, and our chooser is a
non-activating panel. After it closes, **focus is read again and compared with
the target written down at the press** (step 5). Unlocking must never turn
"type into Safari" into "type into the prompt's parent window". On Wayland this
re-check is impossible (see section 3).

Auto-type needs a process that holds the opened vault, or that can ask the
extension for one entry (section 5). The web app **never unlocks anything for
another program**, so it is not an auto-type surface. The web app and the
browser extension cannot type into other apps. They stay the place where
entries and sequences are edited and where a browser page is filled (the
extension fills with a verified page origin, which auto-type can never have).

### Relationship to AutoFill

Both are fills. AutoFill (macOS system AutoFill and the iPhone) hands a value
to the system, which puts it in a field the system knows. Auto-type has no such
field: it types keys at whatever window is in front. AutoFill is safer where it
exists, and auto-type is what works in a terminal, a desktop app, a remote
desktop window or a virtual machine. kayg wants both; this paper covers
auto-type only, and the Mac helper that asks the open Secrets app is the
presets paper's business.

## 2. Platforms: what each mechanism needs

For each: sending keys, reading the focused window, the global shortcut,
permission prompts and limits.

### macOS

- **Sending keys.** Quartz event services: build a keyboard event, set the
  Unicode text it carries (`CGEventKeyboardSetUnicodeString`), post it. The
  Unicode route types the character itself and does not depend on the keyboard
  layout. Three details come from the existing helper code:
  - Post with `CGEventPostToPid` to the target's process, from a
    `CGEventSource(.privateState)`, as `Input.swift` already does (lines 65 and
    145), so the event reaches that process only and does not change the state
    of real keys.
  - Post **one Unicode scalar (or one surrogate pair) per event**. The
    call truncates a longer string at 20 UTF-16 units (`Input.swift` posts one
    scalar per down and up pair, lines 210 to 217), so a long password in one event would be cut.
  - **Measure** that `postToPid` still reaches a focused password field while
    Secure Event Input is on (section 3).
  The Accessibility permission is required to post events to other apps
  (`AXIsProcessTrusted`, `CGPreflightPostEventAccess`; the code already checks
  both for window control).
- **Reading the window.** The frontmost app's name needs no permission
  (`NSWorkspace`), and is only what the card shows. **The app's identity is not
  its bundle id**, which is an unsigned `Info.plist` string any program can
  claim. It comes from the code signature of the pinned process
  (`SecCodeCopyGuestWithAttributes` on its PID or audit token): `apple:<signing
  id>` for a platform app, and `team:<Team ID>:<signing id>` for a Developer ID or
  App Store app. The app checks the dynamic signature with `SecCodeCheckValidity`
  against the Apple platform, Developer ID or App Store anchor before it reads
  anything, and takes the signing id from the signed code directory
  (`kSecCodeInfoIdentifier`) and the Team ID from `kSecCodeInfoTeamIdentifier`,
  never from `Info.plist`; a failed check means no usable identity. A target with **no usable identity fails closed**: an unsigned
  or ad-hoc signed program, a program with no bundle (a nil bundle id), and a
  shared interpreter runtime (python, java, node, a bare Electron shell). Its
  matches are always marked unverified, never preselected, and never eligible
  for a trusted rule or an app-scoped secure-field opt-out. Any future Mac code that keys behavior on another app uses this
  code-signing identity rule, never the bundle id from Info.plist. The window title comes from the Accessibility API
  (needs the same Accessibility grant), and the same API gives the window
  element that is recorded as the immutable handle and, at the
  press, the focused element inside it (`kAXFocusedUIElementAttribute`) and its
  role and subrole (`AXSecureTextField` or not), and again at each secret placeholder
  once focus has settled after a focus-moving key. Two rules: handles are compared
  with the public `CFEqual` on `AXUIElement`, **never** through the private
  `_AXUIElementGetWindow` call that would give a `CGWindowID`; and every
  Accessibility call first sets a short `AXUIElementSetMessagingTimeout`, so a
  hung target cannot stall the press. The other route, the window
  list, only gives titles to apps with Screen Recording permission, so it is not
  wanted.
- **Global shortcut.** A system hot key (Carbon `RegisterEventHotKey`) needs no
  permission to my knowledge. An event tap would need Input Monitoring, which
  is a worse prompt and sees every key. **Measure** that the hot key still
  fires while another app has Secure Event Input on.
- **Prompt and limits.** One Accessibility entry in System Settings. The code
  already knows that on macOS 27 the pane is renamed. Accessibility and
  `CGEventPostToPid` need an **unsandboxed build, signed with a Developer ID and
  notarized**. An ad-hoc development build ties the grant to its code hash, so
  the grant is lost on every rebuild (developers re-grant it each time). macOS ties the grant to the app's **code-signing designated
  requirement** (the Team ID and the bundle id), so an update that changes
  either loses the grant. This is the operating system's rule.
  `infraternal-code-identity` is a different thing: our own check of who is on
  the other end of a local socket. **The first macOS build has no local socket**,
  because one process does everything. The **later** origin-hint channel from the
  browser extension (section 4) uses `infraternal-code-identity` and carries no
  secrets.
- **Secrets in Swift.** In the infraternal Mac app the typed secret stays in a **locked
  buffer of `UniChar` values wiped with `memset_s`**, never in a Swift `String`
  (which copies, shares and is not wiped).
- **Where it breaks.** Some apps read key codes and ignore the Unicode text
  (some games, remote desktop windows, virtual machines). A fallback that
  sends key codes using the current layout is needed (see "Keyboard layouts").

### Later: Linux under X11

*Not being built now (no Linux interface yet). Plan of record.*

- **Sending keys.** The XTEST extension. It needs no permission prompt and no
  privilege; any client on the display may use it. That is also why X11 has
  **no isolation**: any client can send keys, and any client can read all keys
  (core protocol, XInput2 raw events, XRecord). Nothing here can fix that.
- **Characters that are not on the layout.** The usual method maps a spare key
  code to the missing character for a moment, types it, and maps it back. Every
  client sees the mapping change, and it races with real typing. Needs a
  careful design and measuring (see layouts).
- **Reading the window.** `_NET_ACTIVE_WINDOW`, `_NET_WM_NAME` (title),
  `WM_CLASS` (app) and `_NET_WM_PID`. **All of these are set by the client**, so
  all are claims, not proof. The app's real identity is found by asking the X
  server which process owns the connection (`XResQueryClientIds`, per the
  review) and then reading `/proc/<pid>/exe`. The window's XID is recorded as
  the immutable handle. Three cases give **no usable app identity**, and a
  title match in them is always marked unverified (section 3): a client with no
  `LOCAL_CLIENT_PID` (a remote X11 client), an executable path that cannot be
  read or is ephemeral (some Flatpak and AppImage launches), and a **shared
  interpreter runtime** (python, java, node, electron), where one executable
  runs many different programs.
- **Global shortcut.** A key grab (`XGrabKey`). No prompt. It fails when another
  client already holds that key.
- **Under XWayland.** XTEST alone reaches only X11 windows, not native Wayland
  windows (KeePassXC's guide says the same of its own X11 mode). Per the review,
  XWayland 23.2 and later with the compositor's input-emulation portal bridges
  XTEST to libei after the person consents, but `XGrabKey` and
  `_NET_ACTIVE_WINDOW` still see only the XWayland windows. Measure it.

### Later: Linux under Wayland

*Not being built now. Plan of record. kayg decided that the chooser opens here.*

Wayland is built so one client cannot watch or drive another. There is no
single "type into the focused window" call; each piece goes through the
desktop's portal and the compositor's consent.

- **Sending keys, option 1: the Remote Desktop portal.**
  `org.freedesktop.portal.RemoteDesktop` offers `NotifyKeyboardKeycode`,
  `NotifyKeyboardKeysym` and (version 2) `ConnectToEIS`, which gives a libei
  sender and is "the recommended input method" in the portal documentation.
  Once the libei connection is used, input must go through it only. The person
  approves in a dialog. `persist_mode` 2 plus a `restore_token` lets the app
  start later without asking again; the token is **single use** (each start
  returns the next one) and the app must store it. If the compositor refuses
  the restore, the person is asked again.
  - **Keysyms versus key codes.** `NotifyKeyboardKeysym` takes a keysym. libei
    sends **evdev key codes against the compositor's keymap**, so a character
    that is not on that keymap cannot be sent that way. Per the review, libei
    1.6 and later (May 2026) adds a text interface (`ei_text`) that sends
    keysyms and UTF-8, and not every compositor offers it. The per-compositor
    table in section 7 therefore has an `ei_text` column, and a build job
    measures non-US text through both paths.
  - What a compositor supports differs. GNOME and KDE implement the portal.
    wlroots compositors (Sway, Hyprland, labwc and others) often have no Remote
    Desktop portal; KeePassXC's documentation says they may need a separate
    portal implementation. **Per-compositor and per-version support is not
    verified here; a build job measures a table** (see section 7).
  - The consent dialog reads like screen sharing or remote control on some
    desktops. That wording is not ours, and it may alarm people. **Measure**
    what GNOME and KDE show.
- **Sending keys, option 2: the virtual keyboard protocol**
  (`zwp_virtual_keyboard_v1`). Works on wlroots-family compositors with no
  prompt, and **any client may use it** there, which means any program can type
  as the person. GNOME and KDE do not offer it to ordinary clients. It is a
  fallback for the compositors that lack the portal, with the isolation cost
  spelled out.
- **Sending keys, option 3: input method protocol.** Acting as the person's
  input method can commit a string. Only one input method is active, so it
  fights a real one (Japanese, Chinese, Korean). Not proposed.
- **Sending keys, option 4: `/dev/uinput`.** Works everywhere, including the
  console, but needs a privileged device node and types for the whole system,
  not into one window. It also breaks D436's least privilege. **Rejected.**
- **Reading the window.** An ordinary Wayland client **cannot read the focused
  window's title or app**. Two window-list protocols exist and must not be
  confused:
  - `ext-foreign-toplevel-list-v1` lists top-level windows (identifier, title,
    app id) but has **no focused or activated state**, so it cannot say which
    window is in front.
  - `zwlr_foreign_toplevel_manager_v1` does report the activated window, but it
    is wlroots only and a compositor may withhold it from sandboxed clients
    (`security-context-v1`).
  GNOME does not offer either to ordinary clients, and KDE does it its own way.
  KeePassXC says plainly that it does not track the focused window on Wayland,
  and shows its entry chooser when the title is unavailable. So on Wayland the
  honest design is: **no automatic matching. Always the chooser.** A
  compositor-specific helper (for example a GNOME Shell extension) could read
  the title, but it is a code surface the desktop vendor reviews and a person
  must install; not proposed (kayg decided the chooser, see "kayg's answers"). The build job measures both
  protocols per compositor.
- **Global shortcut.** The Global Shortcuts portal (`BindShortcuts`, then
  `Activated` and `Deactivated` signals, which fire whatever window has focus).
  The app suggests a
  trigger; the desktop decides the real one and tells the app in
  `trigger_description`, and the person can change it in the desktop's own
  dialog. Without that portal, there is no global shortcut on Wayland (Linux question 1
  asks what to offer then).
- **Both portals are needed together**, which narrows the desktops that work
  to GNOME, KDE and any other with both. This matches KeePassXC's own
  requirement for its Wayland mode.

### Windows (later)

- **Sending keys.** `SendInput` with `KEYEVENTF_UNICODE` types characters
  without the layout. Windows blocks sending input to a window that runs at a
  higher integrity level (UIPI), and it cannot type on the secure desktop (the
  password prompt of UAC, the lock screen).
- **Reading the window.** `GetForegroundWindow`, the window title, the process
  image path. The `HWND` is the immutable handle. No prompt.
- **Global shortcut.** `RegisterHotKey`. No prompt.
- **Where it runs.** Same shape as the Mac: the app process owns all three.
  Left for a later paper.

### Keyboard layouts, dead keys and input methods

There are two ways to type a character, and each fails somewhere.

| Way | Good | Fails |
|---|---|---|
| **Send the character** (Unicode text on macOS and Windows; a keysym or UTF-8 text on the Wayland portal) | Right under any layout, including non-US and layouts like Colemak. No dead-key surprises. | Apps that read key codes and ignore text (some games, remote desktop windows, virtual machines). |
| **Send key codes** from the current layout | Works in those apps. | Wrong if the layout changed between the lookup and the type; characters not on the layout cannot be typed; dead keys (typing an accent mark that waits for the next letter) can combine with the next character and change it. |

Proposal: **send the character by default; send key codes per entry or per app**
where that fails ("Type as key presses" in the entry's auto-type settings).
Two limits cannot be fixed by us:

- **Input methods** (for Chinese, Japanese, Korean and some others) can take
  synthetic text into a composition window or convert it. Typing a password
  while one is active can change it. The chooser should say "your input method
  is on" where the platform lets the app see that, and a person can add the
  entry to the key-press list. **Accepted limit**, with measurement.
- **Dead keys.** Character sending avoids them. Key-code sending needs the dead
  key followed by Space. **Accepted limit** for key-code mode.

## 3. The security model

The goal of auto-type is to put a secret in front of a program that asked for
it. The risk is that it goes to a program that did not. Each line below says what
goes wrong, then the mitigation or "accepted limit".

| Risk | What goes wrong | Mitigation |
|---|---|---|
| **Wrong window** | Focus moved between the press and the first key, for example a notification, or a window that opens as the shortcut is pressed. The password lands in a chat. | The target is written down at the press, as a window handle and process id (and on macOS the focused element), and **compared with the focus again before the first key**. A mismatch types nothing and says so. Where the platform has no focus check (Wayland) the chooser is always shown and the prompt names what the person must be looking at. |
| **Focus stolen mid-sequence** | The user name goes into the right field, then another window takes focus and gets the password. | Focus is **re-checked before every key inside a secret placeholder** (window handle and process id for the whole run; on macOS also the focused element, captured at the press and checked before the first key, then after a focus-advancing key before a secret placeholder waited on until focus settles on a **different** element, captured afresh and compared before every key inside the next secret placeholder; a secret field goes only into an `AXSecureTextField`, a visible text field is always refused for a secret, and opaque targets need a local opt-out) and between groups elsewhere, where the title is re-checked against the rule's pattern (or the extension-verified origin). A mismatch stops, wipes and says "Stopped: the window changed". Cannot be checked on Wayland (**accepted limit**, and the reason delays should be short there). Even on macOS and X11 the window can change between the check and the key; that gap is one key long and is **accepted**. **Also accepted:** a switch of tab, pane or canvas inside one window that keeps the same focused element is not seen; where the extension has verified the tab's origin it is re-read too, but nothing else catches it. **Browsers, said plainly:** a hostile page on an approved origin can show a password field or flip `type="text"` after the capture, so for browsers the extension's fill or AutoFill is the real boundary, not these checks. |
| **Held keys** | The person still holds Command or Control from the shortcut, so typed letters fire shortcuts such as Command+Q. | The press waits until the physical modifier keys of the shortcut are up before the first key (step 2), **and again right before the first key after the card closes** (step 5): it polls until Command, Control, Option and Shift are all released, within the cap, and fails closed if any is still held. On macOS, X11 and Windows it polls the modifier state. **Wayland offers no such poll**, so the app waits for the Global Shortcuts portal's `Deactivated` signal, with a short cap. If the keys stay down past the cap, it types nothing and says so. **Residual, to measure on GNOME and KDE:** whether `Deactivated` fires only after every modifier is up, or when the shortcut's main key lifts while a modifier is still held. If it fires early, a held modifier can still turn the first typed key into a shortcut; the build job reports the result and the paper's text is changed to match. |
| **A window title that lies** | Many apps set their window title from content nobody vetted: a web page in a browser, a remote computer's escape sequence in a terminal (OSC 0 and 2), the guest in a remote desktop or VNC viewer, an Electron or web-view app, a mail, chat or document viewer. The match picks the entry for the title, and the password is typed into the wrong thing. This is phishing, and the title proves nothing. Any app can do it, not only the kinds listed. | **Fail closed.** Titles are a **hint**, in every app. **Every title-based match is shown in the card marked "title only, unverified"** with the app and the claimed title ("the window says"), **with no row preselected**, and **typing always needs a pick on the card, with no exception**. The "unless" clause scopes only the mark and the preselection: (a) when the browser extension verified the focused tab's real origin and the match uses that (tab rules, section 4), the mark is dropped and the row is preselected, and (b) when the person marked **that exact rule (app plus title pattern) as trusted on this device** and it is reviewed, the mark is dropped and the row is preselected. **The card still opens, and a pick is still needed, in every case.** There is no list of "safe" apps, because no list keeps up with every Electron or web-view app, terminal, browser or editor (repository and file names appear in titles). A trusted rule is **never** honoured for a shared interpreter runtime, an X11 window with no `LOCAL_CLIENT_PID`, or an executable path that cannot be resolved or is ephemeral (section 2); those are always marked unverified. Marking a rule trusted shows a **spoofing warning** ("any page or program can set a title like this one"), and trust is per rule, never per whole browser or terminal. Never match on title alone: the rule is app plus title, and a rule with no app part is only a hint listed lower in the card (section 4). On X11 the app identity comes from the process (section 2), because the class and name are set by the client. |
| **Keyloggers and input monitors** | Anything that watches keys sees the password as it is typed. | **Accepted limit.** Nothing can hide typed keys from a monitor on X11 (any client can read them). macOS apps with Input Monitoring see ordinary keys, and Secure Event Input (below) is the only shield. Wayland hides keys from other clients, which is a real advantage. Fill by AutoFill or the extension, which do not type keys, is the answer for sensitive sites. |
| **Another app sending keys while the secret is in memory** | A program with Accessibility or XTEST can type into the same window mid-sequence, or press Enter early. | **Accepted limit.** Short sequences and short delays shorten the window. The secret is read into memory one group at a time (see below), so another app cannot read the whole entry from there if memory is locked and dumps are off (D432). |
| **Screen locked** | The shortcut fires, or a queued sequence runs, on the lock screen. | The app refuses when the screen is locked, the session is switched away, or the device is asleep, and on a lock event it **wipes at once** (the sleep, lock and fast-user-switch listeners the presets paper already requires). Measure on each platform: macOS, logind `LockedHint`, the desktop's own screensaver. |
| **Secure input fields** (macOS Secure Event Input) | The target field asks macOS to keep other programs from reading its keys, and may block our events. | Not yet known: the public notes say it stops other programs **watching** keys; one third-party report says it also stops synthetic keys for the session, and a password manager forum thread says another app's Secure Input broke other tools' hot keys. Apple's own page says nothing about synthetic events. **Measure on macOS**: does an event posted with `postToPid` reach a focused password field while Secure Input is on, from both the Unicode and key-code paths. If it does not, auto-type must say so ("this field blocks typing, use AutoFill") and never try a workaround. **Our own app must never turn Secure Event Input on and leave it on** (one password manager's bug kept it on while locked and broke other apps). |
| **The clipboard** | Anything on the clipboard is readable by any app and by clipboard managers. | **Never used.** Not as a fallback, not for long values. There is no setting for it. Test: a clipboard watcher sees nothing during a type. |
| **How long the secret is in memory** | A dump, swap or a crash report could hold it. | The secret is read from the opened vault **at the moment of the group that needs it**, into a locked, zeroized buffer (on macOS a `UniChar` buffer wiped with `memset_s`, never a Swift `String`), and wiped when that group is sent. The opened vault itself stays in memory for as long as the app's lock clock allows, in the same locked memory as the app's other secrets (D432), and that is **longer than the typing**; only the typed copy is short-lived. The auto-type fields of the vault are wiped with the rest (build job: expose them in `OpenVault` and add them to `wipe_plain_values`). **Accepted limit:** the keys, once posted, sit in the operating system's event queue as ordinary events, and the app cannot wipe those copies. **Linux under 5(a) is worse, and the paper says so:** the secret crosses the browser (unwipeable JavaScript strings and the browser's own IPC), kernel pipes and socket buffers, and sits in the auto-type process for the whole sequence. That is an **accepted limit** and a real trade-off against 5(b) (question 4). The bridge binary sets `RLIMIT_CORE=0` at start, sets `PR_SET_DUMPABLE=0` once the auto-type program has checked it and replied (section 5), and zeroizes its buffers the moment it has forwarded them. |
| **The server** | A hostile server (D491) tries to read, or to steer, what is typed. | The server **cannot see anything auto-type uses**: window titles, app names and sequences are content (`untrusted-server.md` section 4); entries, sequences and associations are stored as ciphertext inside the vault; matching and typing happen on the device with no network call. The server can **withhold or serve an old copy** of a vault (a stale sequence), the same as for any fill. It cannot edit a sequence it cannot decrypt. A hostile web page the server serves can edit an entry in a tab where the person has the vault open, but that tab can already read every secret in it, so auto-type adds nothing. **The web tab never unlocks a vault for another program** (it cannot be trusted for that, D491). Imported vault files carry sequences made by others: the importer checks them with the same limits as a typed one (section 4), and **every non-default sequence from an imported or shared vault stays off until the person has reviewed it on this device**: an entry's own sequence, an association's sequence and a group's `default_autotype_sequence` alike. The review is local device state, keyed to the exact text, so an edit by a collaborator invalidates it (section 4). |
| **Same-user processes on Linux** | Any program run by the same person can talk to the same session buses and files. | One row per attack, with what is done and what is accepted. **App id:** an unsandboxed process can take an `app_id` through the portal registry (`org.freedesktop.host.portal.Registry`), so the portal cannot prove who the app is. **Accepted limit**, stated in the portal consent text where possible. **Restore token:** it is stored on disk, so a same-user process can steal it and start a silent Remote Desktop session. The token file is mode 0600 in the app's own directory and the token is single use (a stolen one is spent by the next start, which makes the real app ask again, and that is the visible signal); the rest is **accepted**. **Shortcut injection and chooser driving:** a same-user process can send the `Activated` signal or drive the chooser. A signal's sender header is always the sender's unique bus name (`:1.x`), so it can never be compared with the well-known name. The app therefore subscribes with a **match rule `sender='org.freedesktop.portal.Desktop'`** (the bus resolves the owner), or compares against `GetNameOwner` and follows `NameOwnerChanged`, and it also checks that the signal's `session_handle` is **its own session**. Both checks apply to `Activated` and to `Deactivated`. The chooser has no IPC control interface and reads input from the compositor. **Accepted limit:** a stolen restore token, a wlroots virtual keyboard or any other compositor-injected input can still drive the chooser or type as the person. **Reading our memory:** the app sets `PR_SET_DUMPABLE=0`. **Chooser focus race:** focus returns to the target asynchronously after the chooser closes and **cannot be checked on Wayland**; the person is told so (**accepted limit**). **Accessibility bus:** when AT-SPI2 is on, same-user processes can observe text and key events, which is the Linux version of a key logger (**accepted**, and the settings page says so). |
| **Wayland's isolation** | Wayland stops other clients reading keys or typing (a benefit), and stops us reading the focused window (a limit). | The benefit is kept: use the portal with consent. The limit is **accepted**: always the chooser, prompt tells the person what to look at, no focus re-check. The virtual keyboard fallback gives the benefit up on the compositors that offer it to any client (section 2). |
| **A sequence that does harm** | An imported or shared entry has a sequence that types a password in the wrong place, runs forever, or presses keys that start programs (for example the launcher key, a terminal and a command). | The sequence language has **no commands, no loops, no repeat counts and no running of programs**. It also **has no launcher, operating-system or window-switching keys**: no Command, Super, Alt or Control as a modifier, so none of Alt+F2, Alt+Tab, Command+Space or select-all-and-copy. Shift is allowed. Length, delay and key-count are capped, and a sequence that goes over refuses to run (section 4). A custom sequence, an association's sequence and an inherited group default in an imported or shared vault are **off until reviewed** on this device (section 4). |

## 4. The sequence and the matching

### Where the data lives

The vault is a KDBX file, and KDBX already has per-entry auto-type fields: an
on/off switch, a default sequence, and associations of a window pattern to a
sequence. The pinned `keepass-rs` fork counts them (code above). **Proposal: use
those fields**, so an imported vault keeps its sequences and export loses
nothing. Two additions:

- An association has **no app field and no id**. There is **one rule store**: the
  entry's `CustomData` key `infraternal.autotype.rules.v1` (section 4, "The rules
  that keep it safe"). A rule that belongs to an association carries its
  **assoc_hash**, so a KDBX export still carries the standard window pattern and
  sequence and other programs ignore the extra key. The older key
  `infraternal.autotype.apps.v1` is **an import-compatibility layer only**: it is
  read when a vault has no rules.v1 record for the same association, never
  written, and **rules.v1 wins on any overlap**. The
  association hash is a **canonical hash of the association's (window pattern, sequence text)
  that selects a set of rules**, never by position, so another program reordering the
  associations changes nothing. **Fail closed:** an association whose hash
  matches no app part (after an edit to its window pattern or sequence, or an
  import with no `CustomData`) is a **title-only weak hint listed low in the
  card**, never preselected, never a silent pick. The same holds for a rule
  imported from another program with no app part.
- The vault code must expose these fields and wipe them (section 3).

The shortcut and the auto-type on/off switch are device settings, never synced.
The preset they follow is the device's own. What auto-type
stores is therefore: the shortcut, the switch, the Wayland restore token, the
local review and trust marks (below), and the sequences and rules (inside the
encrypted vault). None goes to the server in readable form.

### Review and trust: local device state, never in the vault

A sequence or a rule that someone else made must be looked at before it types,
and the vault file cannot be allowed to say it was looked at. So:

- **What needs review.** In a vault that was imported or is shared, **every
  non-default sequence**: an entry's own sequence, an association's sequence,
  and a **group's `default_autotype_sequence`** (a hostile group default would
  otherwise reach every entry under it unreviewed). Anything from a vault the
  person made and has not shared is not gated.
- **Where the marks live.** "Reviewed" and "trusted" are stored **only in local
  device state**, beside the shortcut. They are never written into KDBX
  `CustomData`, never exported, never synced and never part of a share, because
  an import or a share could arrive with them pre-set. **They hold digests, not
  rules:** each mark is a keyed digest (HMAC-SHA256 under `MarkKey`, below), and
  the local state never holds a raw app name, title pattern or sequence text.
  **No secret key sits on disk or in the extension's `storage.local`** (an
  extension cannot create a 0600 file, and a plaintext key beside the marks would
  let a same-user process forge reviewed or trusted marks). The device stores
  only a **non-secret random salt** (32 bytes, per device, never synced).
  `MarkKey = HKDF-SHA256(ikm = AccountDek, salt = the device salt, info =
  "infraternal/autotype-marks/v1|" || user_id, L = 32)` is derived **in memory at
  unlock** and wiped on lock. Marks therefore cannot be checked, and no new one
  made, while the app is locked. Presets are per device with no sync key (D503), and the extension stores no
  Secrets secret in `storage.local`; this design stores none either. So it does not
  break the rule that a locked app keeps no titles, URLs or rules in plain form
  (step 3). On Linux under 5(a) the marks live with the extension, and **the
  extension enforces the review gate itself before it releases any field**.
- **How a review is keyed.** There are **four distinct domain strings**, and
  every field of each digest is length-prefixed:
  - `infraternal/autotype-seq-review/v1` over (vault id, scope kind, entry id,
    defining group id or empty, window pattern or empty, exact sequence text).
    The **defining group id** is the ancestor group that carries the default
    sequence.
  - `infraternal/autotype-app-binding-review/v1` over (vault id, entry id, app,
    pattern kind, pattern, field key or empty, assoc_hash or empty).
  - `infraternal/autotype-rule-trusted/v1` over (vault id, entry id, app,
    pattern kind, pattern, field key or empty, assoc_hash or empty).

  **assoc_hash is bound into both rule digests**, rather than adding the app to
  the sequence review, so a rule that points at one association's sequence needs
  a fresh review and a fresh trust when that sequence or window pattern is
  edited, and the sequence review stays about the text alone.

  The **pattern kind** is `window_title` or `tab_origin`, length-prefixed like the
  other fields, so a title rule and a site rule with the same text never share a
  digest. The **field key** is namespaced: `std:<field>` for a standard field
  (`std:username`, `std:password`, `std:url`, `std:notes`, `std:totp`,
  `std:title`),
  `custom:<name>` for a named field, or empty. A custom field named "password"
  is `custom:password`, so it can never collide with `std:password`.
  - `infraternal/autotype-secure-field-optout/v1` over (vault id or empty,
    entry id or empty, app): the local opt-out that lets a password type into
    an opaque target (section 1, step 6). **Invariants:** a non-empty entry id
    needs a non-empty vault id, and the app is always non-empty, so it is never
    scoped to a bare entry.

  Any edit, by a collaborator or by anyone, changes the digest, and the
  sequence is off again until it is reviewed again. A group default that an
  entry inherits is approved **per (vault, entry, group, sequence)**, so a
  collaborator who moves a high-value entry into an already-reviewed group needs
  a fresh review. **Reviewing an app binding never makes the rule trusted**: the
  two use different domains. **The pattern kind and the field key are part of both digests**, so
  pointing an already-reviewed or trusted rule at a different field (or adding a
  field to a rule that had none) needs a fresh review, and a rule bound to the
  user name cannot be turned into one bound to the password unseen.
- **Imported app bindings are hints.** App parts that arrive in `CustomData`
  from an import or a share are **unreviewed weak hints**: they are listed
  low in the card, never preselected, and never type alone, until the person has reviewed that rule on this
  device.
- **Trust is per rule.** A trusted mark covers one (app, title pattern) rule,
  never a whole browser or terminal (section 3).
- **Undo, Delete and revoking purge the local marks.** Undo or Delete on a rule
  deletes its app-binding-review and rule-trusted digests from this device.
  Untrusting a rule deletes its trusted digest. Deleting or clearing any custom
  sequence (an entry's own sequence, an association's sequence, or a group's
  default sequence) deletes its seq-review digests; for a group default, the app
  computes and deletes the digests of the entries under that group while the
  vault is open. Revoking a secure-field opt-out
  deletes its opt-out digest. So a rolled-back vault, or a collaborator who adds
  the same rule again, brings it back **unreviewed, listed low and not
  preselected**, never with an old mark.

### The sequence language (proposal)

A sequence is plain text of **keys, placeholders and delays**:

- Text typed as written.
- Fields: user name, password, URL, notes, a named field. The code placeholder
  for a one-time code is allowed, but a sequence that contains one **always
  shows what will be filled in the card (by field kind, never the code digits),
  in every preset**, which kayg settled
  for fills with a code. A sequence references only the fields it names, and
  the one-time-code placeholder is the **computed code, never the seed**.
- Special keys: Tab, Enter, Escape, arrows, Home, End, Backspace, Delete,
  function keys, and **Shift** held for one key. **No Ctrl, Alt, Command or
  Super**, and no launcher, operating-system or window-switching keys, because
  with them a sequence could open a terminal, switch windows or copy text,
  which defeats "no running of programs".
- Delays: a fixed pause, with an upper cap per pause and in total.
- Not allowed: running a program, a loop, any repeat count, a condition,
  reading another entry, or a placeholder that reaches the clipboard. (An
  earlier draft allowed "a small cap" on repeats; there is none.)

The set of placeholders and special keys is the **medium** set kayg chose (answer 7;
see the comparison below). The parser handles
secrets and untrusted text (imported files), so it gets the **strictest
review**: a fixed grammar, no regular expressions on titles (a glob or literal
match only, so no catastrophic matching), length limits, and a fuzz test.

### How the sequences compare with another password manager's

kayg asked what KeePassXC does. This is from its public documentation, read on
2026-12-11 (see Sources): the auto-type page, its placeholder and action
reference, and its keyboard shortcuts page. Our set is the **medium** one kayg
chose. "Match" means the same idea in our language, "skip" means we leave it out.

| Their feature | Ours | Why |
|---|---|---|
| Placeholders `{TITLE}`, `{USERNAME}`, `{PASSWORD}`, `{URL}`, `{NOTES}` | **Match** | Plain fields (`std:title` is the entry's title field). A password or a protected field is a secret field and keeps the secure-target rule (section 1). |
| `{TOTP}` | **Match**, as the computed code only | The seed never leaves (section 3). A sequence with a code shows what will be filled in the card, by field kind and never the code digits. |
| `{S:ATTRIBUTE_NAME}`, a named field | **Match** | Same rule: a protected named field is a secret field. |
| Keys `{TAB}`, `{ENTER}`, `{ESC}`, `{HOME}`, `{END}`, `{BACKSPACE}`, `{DELETE}`, arrows, function keys | **Match** | Needed for real sign-in forms. |
| `{INSERT}`, `{CAPSLOCK}`, `{PGUP}`, `{PGDN}` | **Skip** | No sign-in needs them, and Caps Lock changes system state and can garble the next characters. Can be added if measured to be needed. |
| `{LEFTBRACE}`, `{RIGHTBRACE}` | **Match** | Literal braces in text. |
| `{DELAY X}` pause and `{DELAY=X}` typing delay | **Match, with caps** | Slow pages need them. Each has an upper cap per use and in total, so a sequence cannot stall the press. |
| `{KEY X}` repeat a key X times | **Skip** | We have no repeat counts or loops (section 3). |
| Modifiers `+` Shift | **Match**, one key at a time | Needed for capitals in some forms. |
| Modifiers `^` Ctrl, `%` Alt, `#` Win or Cmd | **Skip** | Safety. They let a sequence open a launcher, switch windows or copy text. |
| `{CLEARFIELD}` | **Skip** | It works by select-all and delete, which needs a Command or Control modifier. |
| `{PICKCHARS}` (pick some characters from a dialog) | **Skip for now** | It needs its own prompt that shows part of a secret. A later card row could do it, masked. |
| `{MODE=VIRTUAL}` (Windows virtual keys) | **Skip** | Windows only, and Windows is later. |
| `{REF:...}`, `{T-CONV:...}`, `{T-REPLACE-RX:...}`, `{URL:HOST}` and other reference placeholders | **Skip** | `{REF}` reads another entry, which we forbid, and the regular-expression replace is a regular expression. `{URL:HOST}` and similar may come later. |
| A sequence per window title, and a default for the whole database inherited by child groups | **Match** | Our associations carry a sequence, and a group default is inherited (section 4). |
| Wildcard `*` in a title, and a title between double slashes as a regular expression | **Match the wildcard, skip the regular expression** | kayg's answer 6: a simple glob, no regular expressions. |
| A blank title offers extra sequences for every window | **Skip** | A rule needs an exact app and a pattern. The card's rows column already lists every sequence of an entry. |
| A selection dialog when there is no match, several or "always ask" | **Match, and always** | Our card opens on every press. |
| Type only the user name, password or code from a menu | **Match** | They are rows in the card's rows column, and shortcuts of their own (section 5). Copying to the clipboard is skipped: nothing here uses the clipboard. |
| Entry-level auto-type into the previous window | **Skip** | They warn it can type into the wrong window. Ours always starts from the window in front. |
| Start delay and inter-key delay settings | **Match** | Settings with caps. |
| Remember the last used entry between presses | **Skip for now** | The card already puts the associated entry first. A remembered entry would only reorder, and can be added later. |

### Matching a window to an entry

**Matching is automatic by default** (kayg's answer 6). The person does nothing
to teach it. On every press the card is built from these sources, best first:

1. **An association rule** for this app and this window or tab, if one exists
   (below), which puts its entry, and field, first, and preselects it only under
   the preselection rule of section 1.
2. **The entry's own URL and title fields.** The site name in the URL, and the
   entry title, are compared with the window's title as a **title-only weak hint**.
3. **The real address of the focused browser tab**, once the extension channel
   exists (below). It matches the entry's URL host and is **not** "unverified",
   and an extension-verified tab match is preselected.
   Until that channel exists, a browser window is matched by title only and is
   marked unverified.
4. **Everything else**, listed below the matches with the search box.

A title-only match never types silently: it is shown at the top of the card
marked "title only, unverified" with **no row preselected**, and typing needs a
pick. The match language is **a
simple glob and a literal app**, with **no regular expressions**.

A rule is a pair: an **app** (on macOS its code-signing identity, `apple:` or
`team:` as in section 2; on Linux the executable found from the
process; on Windows the executable) and a **title pattern** (a glob). Scoring:

1. Rule matches app and title: strong.
2. Rule matches the app only: weak.
3. Title text matches alone, or a rule with no app (imported, or whose hash
   matches nothing): **never enough**, a weak hint listed low in the card.

**The default for a URL entry** is a title-only weak hint built from the URL's
site name. It is listed in the card but never preselected. It becomes a strong rule only when the
extension verified the origin (tab rules, section 4) or the person **promotes it to an
(app, title pattern) rule**. It is preselected only when that rule is also marked
trusted on this device and reviewed (section 1), and typing still needs a pick.

The card opens on every press and typing always needs a pick (section 1). A
strong match is listed **first**, and the fail-closed rule in section 3 applies
**in every app**: the match is marked "title only, unverified" with no row
preselected, unless the extension verified the origin, or that exact rule is
marked trusted on this device and reviewed, in which case the mark is dropped and
the row is preselected. Several matches or
none: the card lists them ordered best first, with a search box. The card shows
names and user names, never passwords, and it names the target above the list.

### Associating windows and tabs with entries, and with fields

#### The manual flow: "Associate this window with..."

Automatic matching will miss some windows, so the manual step has to be quick
and obvious. It starts from the card, as kayg asked, and has no separate
settings screen to find first:

1. **Start.** On the window, press the card's shortcut (or the Associate
   shortcut, section 5). The card's header always has an **"Associate this
   window with..."** action, and the Associate shortcut opens the card in this
   mode directly.
2. **Pick the entry.** The card changes its heading to "Associate Safari, 'GitHub'
   with...". It shows the same list and the same search box, with the best
   guess first (the cursor starts there, and nothing is saved until Return). Type
   to filter, Return to pick.
3. **Pick the whole entry or one field.** Return on the entry, or Right or Tab
   as in a normal press, moves into the entry's rows in the right column, with
   its default sequence first and selected. Return on the default sequence binds
   the rule to the whole entry, so the common case is Return twice. Return on a
   field row binds the rule to that field ("type the user name only here").
   Left or Shift-Tab goes back to the entries.
4. **See the rule in plain words, and fix it if needed.** A single line reads
   "When Safari shows a window titled 'GitHub*', offer 'GitHub login' first." The
   pattern is **suggested from the window**: the volatile parts (a page count, a
   file name, a date) become `*`. It is editable in place, with a live "matches
   this window: yes" check beside it. A pattern that is only `*`, or has no fixed
   text, is refused.
5. **Browsers with the extension.** The line offers "or this site
   (github.com)" instead of the title, which matches the real address and is not
   marked unverified.
6. **A warning where it matters.** Whenever "Preselect this next time" is turned
   on for a title rule, whatever the app, the line shows "any page or program can
   set a title like this one", the same spoofing warning as section 3. There is
   no list of browsers, terminals or remote desktops. The switch, **off by
   default**, marks the rule trusted. For a target with no usable app identity
   (section 2) the switch is **disabled**, with the reason shown. Creating or
   trusting a rule **never marks an unreviewed imported or shared sequence or
   rule as reviewed**.
7. **Confirm.** Return saves the rule. The card closes with a one-line note
   "Safari 'GitHub*' now lists 'GitHub login' first. Undo", and Escape or Undo
   removes it. The note is a transient in-app panel, never a Notification Center
   entry, and is never logged. The rule is saved with the entry, inside the encrypted vault, and
   is marked reviewed on this device at once, because the person made it here.
8. **See and remove rules later.** An entry's expanded rows in the card include a
   "Rules" row listing its rules. Delete on a rule removes it.

Making a rule **does not** mark it trusted, unless the person turns on "Preselect
this next time". Trusted is a separate, per-rule choice (section 3) that only
removes the "unverified" mark and allows preselection, and the card still opens
and a pick is still needed.

#### The rules that keep it safe

kayg's answer 4 asks that a window or a browser tab can be linked to an entry,
and optionally to **one field** of it (a rule can say "for this window, type the
user name only"). The safety rules stay:

- **A rule is an exact app plus a title or tab pattern**, a glob, and optionally a
  **field key**. Trust and review are per rule, never per whole browser or
  terminal.
- **The rule schema.** A rule is stored in the entry's `CustomData` under
  `infraternal.autotype.rules.v1`, as records of (app, pattern kind, pattern,
  field key or empty, assoc_hash or empty), every field length-prefixed. The
  **assoc_hash** is the canonical hash of a KDBX association's (window pattern,
  sequence text). It is empty when the rule uses the entry's or group's default
  sequence, and when the field key is set. The Associate flow writes rules.v1. **Precedence, fail closed:**
  when the field key is non-empty, picking the rule types **only that field**
  under the single-field rules of section 1 and **ignores any sequence text**.
  When it is empty, the sequence applies (the association's sequence, or the
  entry's or group's default), **still gated by the sequence review** for an
  imported or shared vault.
- **A rule's text travels with the entry, inside the encrypted vault**, as the
  app parts already do (above), since the app, the pattern and the field key are
  content the server must not read. **The mark that the rule was looked at lives
  only on this device**, as a keyed digest under `MarkKey`. A rule that arrives
  from an import or a share is an unreviewed hint, listed low in the card, until
  the person reviews it here. A rule the person creates on this device from the
  card ("use this entry for this window") is marked reviewed on this device when
  it is made.
- **The review digest includes the field key** (the review and trust domains
  above), so a rule cannot be re-pointed at another field unseen.
- **A title-only match never types silently.** It is marked unverified in the
  card, and typing needs a pick.
- **Tab rules use the real address where the extension is installed.** The
  extension knows the focused tab's real origin, so a tab rule can match the
  **site**, not the page's title, and then it is not "unverified". **Later,
  separate design before build.** The macOS plan: the Mac app authenticates the
  peer by its **kernel audit token** (`LOCAL_PEERTOKEN` on a socket in a 0700
  directory of the user, or the audit token of an `NSXPCConnection`) and checks it
  with `SecCodeCopyGuestWithAttributes` against our team ID and designated
  requirement (`infraternal-code-identity`). It also checks the signature of the
  **browser parent**, and it states the same-user residual that tampering with
  the browser's native-messaging manifests or launch flags is not defended
  against. **The channel carries origin hints only, never secrets or vault
  keys.** The Linux peer checks in section 5 do not apply on macOS.
  **Until that channel is built, a tab rule matches on the title, is marked
  unverified and is never preselected.**
- **An associated entry, or field, goes to the top of the card.** It is
  **preselected only under the preselection rule of section 1** (an
  extension-verified tab rule, or a rule both trusted and reviewed). **The card
  still opens, and typing always needs a pick.** No preset skips the card
  (section 1). A rule bound to a field makes that field's row the preselected
  row inside the entry, under the same rule.
- **A field rule keeps the field rules of section 1.** A rule bound to a secret
  field still types only into a class 1 target, and a rule can never make a
  visible text field receive a secret.

## 5. Where it runs

### macOS: the infraternal Mac app, in its one process

The presets paper puts auto-type and the main app in **one long-lived process**
that holds the opened vault in locked memory. This paper agrees and adds the
rule: **the process that holds the vault is the process that posts the keys**.

| Part | Where |
|---|---|
| Opened vault | The infraternal Mac app process (locked memory, wiped on lock, sleep, screen lock and fast user switch) |
| The global shortcut | The infraternal Mac app (a system hot key) |
| Reading the focused window | The infraternal Mac app (Accessibility) |
| Sending keys | The infraternal Mac app (Accessibility) |
| The unlock | Touch ID or the passkey, through the presets' lock clock and Careful rule |
| The chooser card | The infraternal Mac app (a native non-activating glass panel, section 1) |

### The default shortcut (macOS)

kayg suggested Control-Command-V and asked whether it is usually taken. What
could be read, on 2026-12-11:

- **Apple's list of Mac keyboard shortcuts** has Control-Command with A, D, F, N,
  Q and T, and Control-Option-Command with 8, Comma and Period. It has no
  Control-Command-V and no Control-Option-Command-V. (Support page "Mac
  keyboard shortcuts", https://support.apple.com/en-us/102650.)
- **Apple's Terminal app** uses **Control-Command-V for "Paste escaped text"**,
  Command-V to paste, and Control-Option-Command with R and Slash. It has no
  Control-Option-Command-V. (Terminal User Guide, "Keyboard shortcuts in
  Terminal", https://support.apple.com/guide/terminal/keyboard-shortcuts-trmlshtcts/mac.)
  A global hot key wins over an app's menu shortcut, so with Control-Command-V
  as the auto-type shortcut the Terminal's "paste escaped text" would stop
  working by keyboard, and Terminal is a place people type logins.
- **Not checked:** the shortcut lists of common editors, IDEs, browsers and
  clipboard managers could not be read from their documentation in the
  environment that wrote this, so no claim is made about them.

So **Control-Command-V is not clear**. The nearest clear choice is
**Control-Option-Command-V**, which is in none of the lists read. The
recommendation is that one as the suggested default, with the clash check below,
and it is a default for kayg to confirm (section 6). One data point for the choice: KeePassXC's
keyboard shortcuts page gives Ctrl+Shift+V for its own in-app trigger
(https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/KeyboardShortcuts.adoc).

### Shortcuts settings (macOS)

kayg's answer 9 asks for a versatile shortcuts area. It is one settings page with
**one row per action**, and every action works the same way: pressing its
shortcut **opens the card** (every press opens the card, section 1) with that
action chosen, and typing still needs a pick. The action picks the **row inside
an entry**. The entry itself is preselected only under the one rule of section 1;
for any other entry the card opens with nothing preselected, the action's row is
shown first inside each expanded entry, and the person picks. No action skips the
card.

| Action | The row it chooses |
|---|---|
| Type all | The entry's default sequence. |
| Type user name only | The entry's user name row. |
| Type password only | The entry's password row. It types only into a secure target (section 1). When the only trusted rule is bound to `std:username`, the card opens with nothing preselected, unless the trusted rule covers the whole entry or that exact field. |
| Type one-time code only | The entry's computed code row (a visible text field may receive it, section 1). |
| Open the chooser | The card with the search box focused and nothing preselected. |
| Associate this window | The card in association mode (section 4). |

Each row has:

- **A shortcut that can be rebound or cleared.** Press the new keys to record
  them. A shortcut needs at least one of Command, Control or Option. A cleared
  row works from the card's own rows only.
- **Clash detection, where it can be known.** (1) Against the **other rows** here,
  always. (2) Against the **system's own keyboard shortcuts**, by reading the
  system's shortcut settings, which is measured (the file's format is not
  documented by Apple). (3) Against **another app's global hot key**, where
  registering the same combination fails. (4) Against a **small table that ships
  with the app** of known shortcuts of common apps taken from their public
  documentation (the Terminal's Control-Command-V is the first row). The macOS
  app menu shortcuts of other apps cannot be listed, so (4) is a warning and
  never a block, and the person can keep a clashing shortcut.
- **A reset** for the row, and a **reset all**.
- **An on and off switch per row**, local to this device and never synced, like
  the shortcut itself (see "Rejected so far").

**The capture helper is not used.** It already has Accessibility, but making it
type would mean sending the secret across a process boundary to a helper whose
job is screen capture. `PeerIdentity.swift` already worries about who may talk
to the helper, because it holds the person's grants. The cost of not using it
is a **second Accessibility entry** ("Infraternal") in System Settings next to
the helper's. kayg chose this (see "kayg's answers", item 1).

### Later: Linux, a user service inside the graphical session

*Not being built now (no Linux interface yet). Plan of record, to be built when a
Linux interface exists.*

There is **no Linux client that opens a vault today**. The agent is a daemon
that must not hold vault keys or type keys (D436). Auto-type on Linux needs
a new, small, unprivileged program that runs inside the person's graphical
session, owns the shortcut, reads the window, sends keys and shows the chooser.
It is started by the session (a user unit), and it never runs as root.

The hard part is not typing. It is **how the program gets the vault's entries**.
The browser extension opens vaults by itself (kayg's answer 2 on the presets
paper), so it can serve them. Two ways, and **no silent key**:

- (a) **The extension, over native messaging only.** The program sends the
  target (app and window title as a claim) to the extension and gets back
  candidate names. For the entry that is chosen it gets **only the fields the
  chosen sequence references, for this press, and never a vault key**, in every
  preset. A one-time-code placeholder gives the **computed code, never the
  seed**, and an entry's notes and other custom fields do not cross unless the
  sequence names them. Every press runs in **two phases, match and release**
  (see "Requests" below). The extension keeps the vault under its own holds
  (the presets' browser rows), so Relaxed and Balanced follow them and "Ask
  every time" and second-password vaults follow the rules in section 1. **Said
  plainly: in Careful, every press from a locked vault takes two taps.** The first tap (the passkey with PRF) unlocks the vault for the
  match. The second (an action signature, no PRF) releases the chosen entry.
  Because the extension's preset is its own (D503) and changes only by a local
  change in the extension, this path never types under a looser preset than the
  extension itself holds. The same rule means a stolen laptop's extension is
  not tightened remotely.
  **There is no tab on this path**: a tab served by the server cannot be trusted
  to unlock or to answer (D491).

  The channel, spelled out:
  - **The socket.** The auto-type program creates a Unix socket at mode 0600
    inside a directory at mode 0700 under `$XDG_RUNTIME_DIR` (a directory it
    created and owns). It checks the directory's owner and mode before it
    binds, and the bridge checks the same before it connects. These modes keep
    **other users** out and nothing more. The peer checks below stop a same-user
    process **posing as the bridge**. A same-user process **posing as the
    auto-type program** is not stopped: see the one-way socket-replacement limit
    below. After it connects, the bridge checks the peer's user id
    (`SO_PEERCRED`) against its own, and it does not check the program's
    executable. A same-user process that unlinks or floods the socket to refuse
    service is an **accepted limit**.
  - **Peer checks, and what they cannot do.** The auto-type program
    identifies the bridge by a **pidfd** (`SO_PEERPIDFD`, Linux 6.5 and later),
    so a recycled process id cannot be mistaken for the peer, then reads the
    peer's user id, `/proc/<pid>/exe` and `/proc/<pid>/stat`. Linux cannot read
    `exe` through a pidfd (`PIDFD_GET_INFO`, 6.13 and later, returns only user
    id, group id, pid and parent pid), so the `/proc` reads go by pid and are
    only as good as the pid's identity **during** the reads. So **after** them
    it **verifies the pidfd is still alive**: first `poll(pidfd, POLLIN, 0)`,
    which must return zero events (a pidfd becomes readable when the process
    has exited), and `pidfd_send_signal` with signal 0 only as a secondary
    check. A process that exited and had its pid recycled during the reads is
    refused. For the parent, it reads the parent's `stat` start time **before
    and after** reading the parent's `exe`, refuses if it differs, and requires
    **parent start time <= peer start time** (a parent cannot be younger than
    its child).
    - **Non-dumpable processes cannot be read, so the check is one way.** A process
      that set `PR_SET_DUMPABLE=0` makes `readlink /proc/<pid>/exe` fail with
      EACCES for a same-user caller without `CAP_SYS_PTRACE`. The auto-type
      program keeps `PR_SET_DUMPABLE=0` (it holds secrets), so **the bridge does
      not check the auto-type program's executable at all**. **Accepted
      same-user limit, said plainly:** a same-user process can unlink the
      socket and bind its own in its place, and pose as the program. What it
      gains is **less bounded than it first looks**. In Relaxed and Balanced, with
      a vault unlocked (including a second-password vault while its fixed clock is
      open) and "Ask every time" off, confirmation happens
      inside the auto-type program and release takes no tap, so a same-user
      process that replaces the socket can call match and then release and **get
      the secrets of default or already-reviewed sequences with no prompt**.
      What the extension really enforces is: a locked vault needs the passkey
      unlock; Careful and "Ask every time" vaults need a tap in the extension's
      own window (though the impersonator can forge the target that window
      shows); unreviewed imported or shared sequences are refused; and
      one-time-code seeds are never released. The same applies to a browser or launcher parent that
      is itself non-dumpable: its `exe` cannot be read, and that is outcome 3
      below (refused). Section 7 measures which browsers that hits.
    - **The bridge's own hardening.** The bridge sets `RLIMIT_CORE=0` at start.
      It calls `PR_SET_DUMPABLE=0` **only after** the auto-type program has
      finished checking it and replied with a handshake-ok, and **before any
      request crosses**, so the program's own `/proc` reads of the bridge
      succeed first.
    - **Without `SO_PEERPIDFD` (Linux before 6.5)** the explicit check stays
      mandatory: read `SO_PEERCRED`, then the peer's `stat` start time **before
      and after** reading `exe` and the parent id, and refuse a mismatch or a
      peer start time later than the accept time. **There is still no origin
      trust and no silent typing:** every press confirms locally, as for a
      shared launcher. The reason: `SO_PEERCRED` leaves a window between
      `connect()` and the first `stat` in which an attacker connects, hands the
      descriptor on and exits, and the pid is recycled by the real bridge
      binary. The start-time checks narrow it and do not close it.
      **Residual, stated:** on kernels before 6.5 a same-user process can still
      win that race, which is why the path gets no trust there, and the tests
      for pid recycling (section 7) are scoped to 6.5 and later.
    The browser itself starts the bridge only for the extension's own id (the
    native-messaging manifest), which authenticates extension to bridge.
    Anything else is refused.
  - **The parent, and packaged browsers.** A browser installed as a Flatpak or a
    Snap starts the bridge through a **shared launcher**: the desktop portal's
    WebExtensions interface, `xdg-native-messaging-proxy` or `flatpak-spawn
    --host`. Any same-user process can call a shared launcher (including one
    that took another program's `app_id` through the portal registry, section
    3), so **a shared launcher as the parent never proves a browser**. The
    policy has **three outcomes, and nothing in between**:
    1. **A parent that is an allowlisted direct browser binary** is accepted
       with origin trust.
    2. **A parent that is an allowlisted shared launcher** is accepted with **no
       origin trust (tab matches stay unverified and are not preselected) and no
       silent typing**: the app confirms locally on every
       press (the target and the claimed title in the app's own prompt, plus
       the tap Careful needs). The residual is a same-user program that spoofs
       the extension through that launcher, which the local confirmation shows
       the person and nothing more. Refusing launchers outright is the
       stricter alternative and would leave Flatpak and Snap browsers with no
       auto-type.
    3. **Any other parent, including one that cannot be read, is refused.**
       An unknown parent is **never** treated as a launcher.

    The two lists are measured per packaging by the build job (section 7).
  - **Requests: two phases.** The **extension mints** every request id (at
    least 128 random bits) with a **time to live of about 30 seconds on its own
    clock**, consumed **atomically on first use**, pass or fail. **Match** mints
    a `match_request_id`, which **release consumes in every preset**. **Release**
    mints a separate `release_request_id` **only when a tap is required**.
    - **Match.** Listing candidates needs the vault open, and the extension
      keeps none open (the presets' clock B, "not kept", in Careful). So if the
      vault is locked, **tap 1 (the passkey with PRF) unlocks it in the
      extension's own window**. That unlock is held **only for this press's
      time to live** and is wiped on release, cancel or expiry. A **fresh
      `match_request_id` is minted for every match in every preset**, bound to
      (`match_request_id`, the allowed (`vault_id`, `entry_id`) pairs, target). The reply is **metadata
      only** and holds **no raw sequence text**: a sequence can contain literal
      text such as a PIN, so even the sequence is not sent before release.
    - **Release.** The recommendation is the auto-type program's own
      **non-activating chooser** for several matches. Release consumes the
      `match_request_id`. Where a tap is required it then mints a
      `release_request_id` and asks for **tap 2**, an action signature without
      PRF (a PRF result cannot sign a request). Its challenge is the unpadded
      base64url of SHA-256 over the domain
      `infraternal/autotype-release/v1` and the length-prefixed
      (`release_request_id`, `vault_id`, `entry_id`, target). Release resolves the entry strictly inside that `vault_id`. It is verified as the #801
      paper's Appendix A says, against the pinned public-key manifest, and
      **refused if the extension has no verified pairing floor**. The bindings
      stop bait-and-switch and replay of one tap for another entry or window.
      They do **not** stop a forged target: that depends on the peer checks
      above. In Relaxed and Balanced, release follows the preset: no tap where
      the presets do not ask for one, and still a consumed `match_request_id`.
  - **Field release.** The extension resolves the entry, parses the sequence
    and applies the review gate itself, and **never trusts a field list from the
    caller**. Before local confirmation (and any tap) it returns **metadata
    only**: the entry id, name, user name, the `vault_id` and the vault name (for the
    chooser) and a summary of the kinds of field
    the sequence uses, and **no literal text from the sequence**. Secret values
    (the password, a computed code, a named field) and the sequence's literal
    text are released **only after local confirmation and any tap**.
  - **The browser's lifetime (MV3).** Only the extension can call
    `connectNative`, so it holds a persistent native port while the browser
    runs; a closed port ends the channel, and the program shows "Open your
    browser" rather than typing.
  - **Origin from the bridge (tab rules, section 4).** The extension's verified
    origin travels over this same channel, so it is only as strong as the
    checks above. **Residual, said plainly:** a same-user program that starts
    the bridge binary directly has a parent that is not on either list, so the
    parent check refuses it; a same-user program that goes through a shared
    launcher is the packaging case above and never gets origin trust (tab
    matches stay unverified and not preselected); and on kernels before 6.5
    nothing gets origin trust, with the same result.
    **Accepted limit:** same-user tampering with the native-messaging manifests
    or the browser's launch flags is not defended against. This is why in Careful nothing crosses without a tap that shows in
    the extension's own window.
  - **Secret lifetime.** Under (a) the secret passes through the browser's
    JavaScript strings and IPC, kernel pipes and socket buffers, none of which
    can be wiped (section 3). That is an accepted limit and one reason to
    prefer (b) where it can run.
- (b) **The program runs the passkey itself**, through a security key or a
  platform authenticator, and holds the opened vault in its own locked memory
  as the infraternal Mac app does. Standalone, but it is **more than a passkey call**: it
  also needs **device pairing and an authenticated fetch** of the vault, a
  **pinned-key manifest with the floor checks**, and **checks of which passkeys and devices belong to the account (roster signatures)**
  (the work the extension lane has not yet done). It needs a library for the
  WebAuthn and PRF flow on Linux, a foundational choice not made here (Linux question
  3). `libfido2` and `authenticator-rs` reach **USB security keys only**; Linux
  platform passkeys depend on `credentialsd`, which most distributions do not
  ship yet.

Owner question 4, asked when Linux is built.

### Windows

The app process, the same shape as the Mac. Later.

### Reuse of the presets' holds

Auto-type adds **no new hold**. Where it runs, it uses the surface's lock clock:

- The infraternal Mac app and the Linux program under (b): the opened vault stays until the lock
  clock ends; a type slides it, except for the fixed second-password clock,
  which a type never slides (section 1). A vault with "Ask every time" asks on
  every press.
- Linux under (a): the extension's holds apply; the program keeps no vault.
- **What is written down.** The shortcut, the on/off switch, the Wayland
  restore token, the local review, trust and secure-field opt-out marks as **keyed digests**, the
  **non-secret per-device salt** for `MarkKey` and, inside the encrypted vault,
  the sequences and rules are stored. **No secret and no typed text is written
  to disk, to the keychain, to `storage.local` or to the server**, and no key
  of any kind is stored by this feature: `MarkKey` exists only in memory while
  unlocked.
- Tightening the preset clears the vault and any pending chooser at once, as
  for every other fill.
- When the preset changes, a chooser that is open is closed.

## Measure in the build

Each item has the fail-closed default that ships if nobody measures, and the
measurement that would relax it.

1. **`{ENTER}` plus `{DELAY}` against the focus-settle cap (macOS).**
   Default: the run stops. Measure: whether the cap starts after the `{DELAY}`,
   with the element from before `{ENTER}` as the baseline, on Safari, Chromium,
   Firefox and Electron.
2. **Linux browser parents that are non-dumpable.** Default: outcome 3, the
   parent is refused. Relaxing this would be an owner question, not a fallback.
   Measure: whether the parent is dumpable, per browser, for distribution
   packages, tarballs, Flatpak and Snap.
3. **Accessibility exposure.** `AXSearchField` is a subrole, and Chromium and
   Electron build their tree lazily (`AXManualAccessibility`). Default: opaque
   elements fall into class 3 and are refused unless opted out, and visible
   text roles are always refused. Measure: exposure across Chromium, Electron
   (with and without `AXManualAccessibility`), native apps, terminals, virtual
   machines, remote desktop and Java.
4. **The clock for the accept time before Linux 6.5.** Default: any mismatch is
   refused, and there is no origin trust before 6.5 (tab matches stay unverified
   and not preselected). Measure: the accept time
   from `CLOCK_BOOTTIME` in `CLK_TCK` ticks, across suspend and resume, with
   the quantization slack verified.
5. **Reading the system's shortcut settings (macOS).** Default: no system
   clash detection, only the other rows, a failed registration and the shipped
   table. Measure: whether the system's symbolic hot key settings can be read
   and their format on current macOS releases, and the exact error when another
   app already holds a global hot key.
6. **Focus return when the card closes (macOS).** Default: if the pinned window,
   process id and focused element are not back within the settle cap after the
   card is ordered out, stop and type nothing. Measure: whether taking key-window
   focus blurs or resets the focused element in Safari, Chromium, Firefox,
   Electron, terminals and native password fields, and the settle time.

## 6. Options and questions for kayg

Plain words. Each option says what it covers and what it costs, and each question
has one recommendation. No question needs a time estimate, and none is given.
Grouped by when an answer is needed, and quickest to answer first inside each group. Questions
that kayg has already answered are not asked again (see "kayg's answers" below):
the preset is per device, the infraternal Mac app presses the keys on the Mac, a press opens a glass card, windows and tabs can be associated with entries, matching is automatic with a glob and no regular expressions, the sequences are the medium set, several shortcuts live in a Shortcuts settings area, Linux is later, a vault can ask every time, a vault with a second password always
needs the password, the extension opens vaults by itself, the web page never
unlocks anything for another program, and no silent key is used.

### kayg's answers

Not asked again.

1. **On the Mac, which program presses the keys? Decided (2026-12-11): the
   infraternal Mac app itself, option (a).** kayg: "the infraternal app itself
   yes (The secrets app lives there, right?)". It does: Secrets lives in the
   infraternal Mac app (`apps/macos`). The password never leaves the process
   that holds it. The cost stays as stated: a second Accessibility entry in
   System Settings next to the capture helper's, and an unsandboxed, notarized
   build. The capture helper does not type.
2. **Unlock presets are per device (D503, 2026-12-11).** kayg: "make the preset
   per device then". Nothing about presets syncs, and there is no `PresetsKey`.
   Auto-type follows the device's own preset.
3. **What a press does (2026-12-11).** kayg: "it should display a very pretty
   glassy card with the current app name / window if that information is
   visible along with the entries to choose, with the recommended / associated
   entry at the top. I should be able to tab it to see a nested / indented key /
   value pairs to select what exactly would I want to type. of course mock this
   up for me, and it's a native macos thing anyways". So every press opens a
   native glass card, and picking is how typing starts. Section 1 describes it.
   A native SwiftUI mockup is being built in `apps/macos` behind a preview flag
   (#888), and its screenshots will be attached to the issue. On the first
   mockup (2026-12-11, 20:40) kayg added: "it would be nice if the glass window
   had the traffic light icons basically the current glass window as a card
   within the macos window container and I suppose you could give it more love
   by making use of columns, header actions, icons, etc? it should be more wide
   than long i feel". So the card is the content of a small window with its
   close button, two columns replace the indented rows, and the header carries
   the card's actions.
4. **Title trust (2026-12-11).** kayg: "yes it should be able to associate
   windows/tabs with auto-type entries (even fields)". So a window or a browser
   tab can be linked to an entry, and optionally to one field of it. Section 4
   describes the association rules and keeps every safety rule.
5. **Linux and Wayland (2026-12-11).** kayg: "we aren't building a linux gui
   yet? and yes open the chooser". Linux auto-type is later, because there is no
   Linux interface now. When it comes, the chooser opens on Wayland (always, with
   no automatic matching).
6. **Matching (2026-12-11).** kayg: "matching should be automatic and any manual
   matching must be extremely intutivie / polsihed with great ui sauce so the
   first but what i said on top of the first/recommended option". Decided: app
   plus a simple glob, no regular expressions. Matching is automatic by default,
   and the manual flow is the polished "Associate this window with..." in the
   card. Section 4 describes both.
7. **Sequences (2026-12-11).** kayg: "agreed (als check what keepassxc does)".
   Decided: the medium sequence set. Section 4 compares it with that product's
   public sequence features and says what is matched and what is skipped.
8. **Default shortcut (2026-12-11).** kayg: "cmd + ctrl + v maybe? i don't know
   if that's usually taken". This was a suggestion with a question in it, so it
   is checked in section 5 and a default for kayg to confirm (section 6).
9. **Extra shortcuts (2026-12-11).** kayg: "agreed, our shortcuts area should be
   very vresatile". Decided: several shortcuts, in a versatile Shortcuts settings
   area with one row per action. Section 5 describes it.

### Asked now (macOS)

None. The two small choices that were open are defaults, below, and nothing
blocks the build on them.

### Defaults to confirm with kayg

These are decided as the defaults shown. They are marked "confirm with kayg", and
a different answer later changes only a setting or a line of text.

1. **Field values in the card: (a) masked, no reveal in the card. Confirm with
   kayg.** Values show as dots. The person picks a field by its name and sees what
   is typed only in the target. Nothing secret is drawn on screen by auto-type.
   Cost: no way to check a value before it is typed. The other option was to
   reveal one value on request, while a key is held, with Touch ID first in
   Careful. That draws a secret on screen where screen sharing or a screenshot
   can capture it. Fill by AutoFill or the app's own entry view when a value must
   be read.
2. **Suggested default shortcut: (a) Control-Option-Command-V. Confirm with
   kayg.** kayg suggested Control-Command-V, which clashes: in the Terminal app
   that chord is "paste escaped text" (see "The default shortcut" in section 5),
   and Terminal is a place people type logins. Control-Option-Command-V appears
   in none of the system or Terminal shortcut lists that were read. Cost: three
   modifiers, a little harder to press. The shortcut lists of common editors,
   IDEs, browsers and clipboard managers could not be read, so it is checked
   against those at build time and by kayg. The Shortcuts settings area (section
   5) warns about clashes and lets the person rebind it. The other options were
   Control-Command-V as suggested, and no default until the person sets one.

### Asked when Linux is built

There is no Linux interface now, so none of these needs an answer yet. They are
kept so the plan is not lost.

**1. Without a global shortcut (a Wayland desktop that lacks the portal), how
should a person start a type?**
- (a) **Offer nothing, and say what to turn on.** No unverified typing. Auto-type
  does not work on that desktop at all.
- (b) **A menu or tray entry "Type this entry" with a short countdown** that
  types into whatever has focus when it ends. Works on every desktop, but the app
  cannot list windows or name the target, so it types blind and cannot check
  focus.
- **Recommendation: (a).**

**2. When Linux is built, what order do the display systems ship in?** (macOS
is first and decided.)
- (a) **X11, then Wayland on GNOME and KDE, then Windows.** X11 has
  the simplest key sending, and Wayland needs the most measuring, but X11 is
  where no program is isolated from another.
- (b) **Wayland, then X11.** Starts with the safer display system,
  and leaves older desktops waiting.
- **Recommendation: (a).**

**3. Which libraries should the build job measure, and how wide? (Nothing is
chosen here; you choose after you see the numbers.)** Candidates are in "Libraries
to measure" below, and nearly all are Linux-only (the Mac needs none).
- (a) **Existing libraries only.** Least code of ours to look after. We depend on
  how well each one wipes buffers and handles non-US text, and on their licences.
- (b) **Existing libraries plus our own thin layer** on the system interfaces
  (X11, D-Bus, Wayland) as a measured candidate. More code of ours to review and
  keep current, but we control memory, wiping and what is pulled in.
- **Recommendation: (b).** It costs only the measuring, and it gives you a real
  alternative to compare.

**4. On Linux, how should the auto-type program get your entries?**
- (a) **Through the browser extension, which already opens vaults by itself.**
  The program asks for one entry at a time and gets only the fields the typing
  needs, never a vault key and never a one-time-code seed. In Careful, every
  press from a locked vault takes two taps: one passkey tap in the extension's
  window to open the vault, and one to release the entry you chose. Smallest. Needs the
  extension and a browser installed. Cost: the password passes through the
  browser's memory and through pipes that cannot be wiped, and it follows the
  extension's own preset, which changes only when you change it in the extension.
  So if a laptop is stolen, its extension is not tightened remotely. You can end
  its sign-in, which does not clear a hold or a vault it already cached.
  Re-pairing only updates a device you still have. Another cost: another program running under
  your account can pose as the auto-type program and pull an entry without a
  prompt while the vault is unlocked in Relaxed or Balanced; Careful and
  Ask-every-time vaults still ask for a passkey tap. This does not change the
  recommendation: (b) removes the cost but needs device pairing and a new
  library, and Careful avoids it today.
- (b) **The program runs the passkey itself** and holds the vault. Works with no
  browser, and the password stays in one locked process. Cost: it also needs
  device pairing, an authenticated fetch, the pinned-key checks, checking which passkeys and devices belong to your account, and a
  new library (see question 3). Security keys work through USB only, and the
  desktop's own passkeys need a service most distributions do not ship yet.
- **Recommendation: (a) first, (b) as the standalone path.** Each part should
  be useful alone, so (b) is the aim. A key kept silently by the desktop is not
  an option.

### Libraries to measure (not chosen; Linux only, asked when Linux is built)

None of these is a recommendation. Every row except the first is Linux-only or
cross-platform, and none is needed until Linux is built. Licences are from memory and **must be
checked against AGPL-3.0-only** before anyone names one.

| Need | Candidates | Measure |
|---|---|---|
| macOS keys, window, hot key | None needed: the Swift app calls the system's own interfaces | Event post time per key, missed keys in real apps |
| X11 keys, window, key grab | A direct X protocol crate with XTEST; a small library of "type this text" helpers; our own thin layer (question 3) | Time per character, memory, how often a remap race drops a key, licence |
| Wayland portals | A portal client crate; a D-Bus crate; our own thin D-Bus layer | Prompt and restore-token behaviour on GNOME, KDE; time to first key; memory |
| libei | A C library `libei` and Rust bindings (`reis`) | Whether GNOME and KDE hand out an input connection; `ei_text` support; correctness for non-US text; licence of each |
| Virtual keyboard protocol | A Wayland client crate and the protocol definitions | Which compositors offer it; who else can use it |
| Window list on Wayland | Protocol bindings for the two foreign-toplevel protocols | Which compositors offer which; whether the active window is reported |
| Passkey and PRF on Linux (question 4 (b)) | `authenticator-rs`, `libfido2` bindings, a platform-authenticator service over D-Bus | Whether PRF works with the key types people own; memory; licence; whether the library wipes what it touches |
| Cross-platform "send keys" crates | Several exist | Do they send Unicode, how they handle layouts, how much they pull in, and whether they hold keys in memory longer than needed |
| Global shortcut crates | Several exist | Do they support the Global Shortcuts portal; focus behaviour |

For each: speed, memory per session, correctness on a non-US layout, licence
compatibility with AGPL-3.0, and whether it can wipe the buffers it touches.

## 7. What a build job must measure, and the tests

### Measure before shipping

- **On macOS:** time from the press to the first key and to the last, for a
  typical 30-character login. Whether the hot key fires while another app has
  Secure Event Input on. Whether Unicode and key-code events posted with
  `postToPid` reach a focused password field while Secure Input is on. Which
  common apps ignore the Unicode route (a terminal, a remote desktop client, a
  virtual machine, a game, a Java app, Electron apps). Memory of the app with the
  vault open and while it types.
- **On X11:** time per character, remap race drops, behaviour with several
  layouts and a layout switch mid-sequence, behaviour under XWayland (including
  the input bridge to libei), and whether `XResQueryClientIds` names the real
  executable.
- **On Wayland, a table per compositor and version:** GNOME, KDE, Sway,
  Hyprland, labwc, others. For each: is there a Remote Desktop portal, a
  Global Shortcuts portal, libei and its `ei_text` interface, the virtual
  keyboard protocol, `ext-foreign-toplevel-list-v1`, and
  `zwlr_foreign_toplevel_manager_v1` (and whether it reports the active window);
  what the consent dialog says; does the restore token survive a restart and a
  compositor restart; what happens when the person says no.
- **Layouts:** US, German (dead keys), French (shifted digits), Colemak and a
  Colemak variant, Japanese with an input method on and off. Each with
  characters that need Shift, Alt Gr, dead keys and a non-ASCII password.
- **Focus settle and roles (macOS):** how long focus takes to settle after
  Tab, Shift+Tab and Enter plus a delay in real apps (to set the cap), whether
  Chromium and Electron targets expose roles only with `AXManualAccessibility`, and, across real apps
  (browsers, a terminal, a virtual machine, a remote desktop client, Electron
  apps, a Java app, native password fields), which expose an Accessibility
  role and subrole for the focused element and which do not, so the opt-out list is
  measured and not guessed.
- **Focus:** the time gap between a focus check and the key; a stolen focus
  after 1, 5 and 20 keys; where focus lands after the unlock sheet or the
  chooser closes.
- **Memory:** a dump after a type shows no password (apart from the system's
  event queue copies, which are the stated limit); the buffer is zeroed; the
  auto-type fields of the vault are wiped on lock.
- **The unlock:** the press to type time in each preset, with a Touch ID in Careful.
- **The native-messaging path on Linux:** the time for one entry to cross, and
  that the program refuses a bridge with the wrong executable, user id or
  parent process; that the bridge checks the socket directory's owner and mode
  (0700, its own user id) and the peer's user id, and does not check the
  program's executable; that a socket outside an owned 0700 directory is
  refused; and that a
  request id works once and dies after about 30 seconds.
- **Packaged browsers:** for each of Flatpak, Snap, a distribution package and a
  tarball install of each major browser, what the bridge's parent is (the
  browser, the portal's WebExtensions interface, `xdg-native-messaging-proxy`,
  `flatpak-spawn --host`), whether the browser process that starts the bridge is dumpable (a
  non-dumpable parent has an unreadable `exe` and is refused, so this says which
  browsers that hits), whether `SO_PEERPIDFD` is available on the
  supported kernels (and so which distributions fall into the no-trust case
  before 6.5), and the cost of the liveness check and the parent start-time
  reads.
- **On Wayland, modifier release:** on GNOME and KDE, whether `Deactivated`
  fires only after every modifier of the shortcut is up.
- **On macOS, window identity:** that `CFEqual` on the Accessibility window and
  focused elements tells two tabs, panes or windows of one app apart where it can,
  and what a hung target costs with the short messaging timeout set.

### Tests

The number of keys and the exact text typed are checked against a **fake window
that records key events**. No test needs a real vault, a network or a server.

Positive:
- Default sequence types user name, Tab, password, Enter in order.
- A sequence with a delay, Shift and a named field types as written.
- A character above the basic plane and a 40-character password type whole, one
  scalar per event.
- Presets: the table in section 1 holds (the card opens when unlocked, Touch ID or
  the passkey first when locked, Careful asks every press before the card);
  Relaxed and Balanced differ only in their clocks; a press slides the app clock;
  tightening clears the opened vault and any open card.
- A vault with "Ask every time" asks in Relaxed and Balanced.
- A vault with a second password: a press does not slide its clock, Touch ID does
  not stand in for the password, and after the clock ends the next press asks
  for the password.
- Every press opens the card in every preset, with no key typed before a pick.
  The best match is listed first. A row is preselected only for an
  extension-verified tab rule or a rule both trusted and reviewed, and Return then
  types its default sequence. An unverified title match is listed at the top with
  no row preselected, and an unreviewed imported or shared rule is listed low and
  never preselected. Right or Tab on an entry moves to its key and value rows in
  the right column, and Return on one field types only that field. The card shows the app and, where it is
  readable, the window title, and omits the title otherwise. Values stay masked.
- A rule bound to a field preselects that field's row only under that same rule,
  still opens the card, never types without a pick, and a field rule ignores any
  sequence text. Reviewing a rule bound to one field does not review
  or trust the same rule bound to another field (the field key is in the digest).
- A secret field picked alone types only into a class 1 target. A visible text
  field, even in an app with an opt-out, refuses it. A computed code can be typed,
  and a one-time-code seed never appears in the card or leaves the vault.
- A sequence with a one-time-code placeholder shows what will be filled in the
  card, by field kind and never the code digits, in every preset.
- Another program reorders the associations: the app parts still match by hash
  and nothing changes.
- `{USERNAME}{TAB}{PASSWORD}{ENTER}` types in full on macOS into a login form
  where Tab moves focus from the user name field to a secure password field,
  with the window and process id pinned, the focused element captured at the
  press and checked before the first key, and focus waited on after Tab until
  it settled on a different element.
- On Linux under (a), Careful with a locked vault and several matches takes
  tap 1 (PRF unlock) for the match and tap 2 (action signature) for the
  release, and the match reply holds no raw sequence text.

Negative (each must type **nothing** and say why):
- The focus changed between the press and the first key.
- The focus changed before the password's group, after the user name was sent,
  and between two keys inside the password.
- The unlock prompt closes and focus now belongs to another app.
- A modifier of the shortcut is still held: nothing is typed until it is up, and
  nothing at all if it stays down.
- Any app, and the match came from a title: it is marked unverified in the card
  unless the extension verified the origin or that exact (app, title pattern)
  rule is marked trusted on this device and reviewed, and it never types without a pick. A
  trusted rule on a shared interpreter runtime, a remote X11 window or an
  unresolvable executable stays marked unverified.
- An unreviewed imported `tab_origin` rule is listed low and never preselected.
  Two entries qualify for preselection at once (a tie): nothing is preselected.
- A rule that is trusted but whose reviewed mark is absent is not preselected.
- A rule's `assoc_hash` is empty or set: editing the association's sequence or
  window pattern changes the hash, and the old review and trust digests no longer
  match. Two rules that differ only in `assoc_hash` never share a digest. A
  rules.v1 record and an apps.v1 record for the same association: rules.v1 wins.
  The Associate flow writes rules.v1 and never apps.v1.
- After Undo or Delete of a rule, a rolled-back vault, or a collaborator adding
  the same rule again, brings it back unreviewed, listed low and not
  preselected. Untrusting, deleting or clearing any custom sequence (entry, association
  or group default) and revoking an opt-out each delete their digests the same
  way, so a restored sequence asks for review again.
- A spoofed `CFBundleIdentifier` does not change the app identity (it comes from
  the code signature). A nil bundle id, an unsigned or ad-hoc signed program and
  an interpreter runtime have no usable identity: always unverified, never
  trusted-preselected, no app-scoped opt-out, and the "Preselect this next time"
  switch is disabled.
- "Preselect this next time" shows the spoofing warning for a title rule in any
  app, with no app list, and trusting a rule leaves an unreviewed imported
  sequence or rule unreviewed.
- A URL entry's default rule (site name plus title) is a weak hint: it is listed
  low in the card and never types alone. After it is promoted to an (app, title
  pattern) rule it is still marked unverified and not preselected, until that
  exact rule is marked trusted and reviewed or the extension verified the origin.
- A trusted mark or a review mark that arrives inside an imported or shared vault
  (in `CustomData` or anywhere else) is ignored.
- A collaborator edits a reviewed sequence: the digest changes and it is off again.
- A group's `default_autotype_sequence` from an imported vault does not type until
  reviewed.
- An association's window pattern or sequence is edited, or the vault is imported
  without the `CustomData` app parts: that association is a weak hint, listed low
  in the card, never preselected, and never types without a pick.
- The title matches but the app does not; the app is set by the client on X11 and
  differs from the process executable.
- The vault is locked: no title, URL or rule is readable from the app's memory or
  files.
- The screen is locked, the device is asleep, or the session is not active.
- A sequence is too long, has too many keys, a delay over the cap, a loop, a
  repeat, a command, Ctrl, Alt, Command or Super, or an unknown placeholder.
- An imported or shared entry has a custom sequence that has not been reviewed.
- An imported association with no app part is listed low in the card, never
  preselected, and never types without a pick.
- The Accessibility permission (macOS) or the portal consent (Wayland) is missing
  or refused: the app says what to turn on, and never falls back to the clipboard.
- On Wayland, no Global Shortcuts portal: the app says so (question 1).
- A secure-input field blocks the event: the app reports it and does not try another route.
- A restore token is refused: the app asks again, once.
- The `Activated` signal arrives from a sender that is not the portal, or with a
  `session_handle` that is not ours: ignored. (A test also checks that the real
  portal signal is accepted, since the unique sender name differs from the
  well-known one.)
- On Linux under (a), the program refuses a bridge with a different
  executable, user id or parent process; the bridge refuses a socket outside an
  owned 0700 directory or a peer with another user id, and does not check the
  program's executable; a request id used twice, or after its time to live, is
  refused; a tap bound to one (request id, vault, entry, target) does not
  release another; and in
  Careful no entry fields cross without a fresh tap.
- The returned fields are only those the sequence names, and a one-time-code
  placeholder never returns the seed.
- On Wayland, the press types nothing until `Deactivated` arrives, and nothing at
  all if the cap ends first.
- A `Deactivated` signal from a sender that is not the portal, or with a
  `session_handle` that is not ours, is ignored and does not start typing.
- The focus changes unexpectedly before the first key of a placeholder, or
  between two keys inside it: nothing more is typed.
- Focus moves to another element (the address bar, a search box) while Touch
  ID or the chooser is open: the check before the first key stops the run and
  nothing is typed.
- The title no longer matches the rule's pattern between two groups: the run
  stops.
- On Linux, a bridge whose parent is an allowlisted shared launcher (portal,
  native-messaging proxy or `flatpak-spawn --host`) gets no extension-origin
  trust and no silent typing, and the person confirms locally. A bridge whose
  parent is on neither list, or cannot be read, is refused. A bridge started
  directly by another program is refused. A peer whose process id is recycled
  between the `/proc` reads and the liveness check is refused (kernels 6.5 and
  later), and a parent younger than its child is refused. On a kernel without
  `SO_PEERPIDFD`, no origin trust and no silent typing is given.
- The extension returns only metadata before confirmation (no raw sequence
  text), ignores a field list from the caller, and releases secret values only
  after confirmation and any tap. In Careful with several matches, no value is
  released before the selection and tap 2, and the vault unlocked by tap 1 is
  wiped on release, cancel or expiry. A `match_request_id` is minted fresh for every
  match in every preset.
- The three-way password rule: `{TAB}` that leaves focus in the user name
  field aborts the run; a visible text-input role or subrole without the
  secure subrole (a plain `AXTextField`, an `AXSearchField`) always aborts, is
  never eligible for an opt-out and stays refused even when another app has
  one; an opaque target (a terminal) aborts unless an opt-out scoped to the
  app, or to the entry and app, is set, never to a bare entry. A tampered or
  unreadable opt-out store fails closed.
- Focus polling: a read that returns the old element twice right after
  `{TAB}` does not abort the run while the cap is open; the run continues once
  the new element is seen twice, spaced, and stops only when the cap ends.
- Linux peer checks: a bridge whose `exe` is readable only because the
  auto-type program checked it first still works after the bridge sets
  `PR_SET_DUMPABLE=0` (the program does not read the bridge afterwards). A
  parent that cannot be read is refused. The bridge does not read the
  program's `exe`. A pidfd that has become readable (`poll` returns an event)
  is refused as exited.
- Tap 2's challenge is bound to (`release_request_id`, `vault_id`, `entry_id`,
  target), is refused when the extension has no verified pairing floor, and a
  `match_request_id` is consumed by release in every preset.
- Marks storage: nothing secret is in `storage.local` or on disk, only the
  non-secret salt; `MarkKey` is gone after lock and marks cannot be checked
  until the next unlock.
- Reviewing an app binding never makes the rule trusted, and the four digest
  domains never collide for the same inputs.
- The local review and trust state holds no raw app name, title pattern or
  sequence text. An entry moved into an already-reviewed group is off until
  reviewed again.
- A fuzz run over the sequence parser and over title globs never hangs and never panics.
- The card, with a real vault: the accessibility tree of the open card holds no
  secret value, length, code or literal (a secret row reads "Password, hidden");
  the live panel's `sharingType` is `.none`; the SwiftUI view state holds no
  password, protected field, seed, computed code or sequence literal; the mask
  has the same length for a 4-character and a 40-character secret; and nothing
  from the card appears in a log. Only the mock with fake data may skip the
  `sharingType` check.
- Flipping a rule's pattern kind between `window_title` and `tab_origin`, or
  naming a custom field like a standard one (`custom:password` against
  `std:password`), invalidates the review and trusted marks.
- A modifier still held after the card closes: nothing is typed, and nothing at
  all if it stays down past the cap.
- A custom field marked protected, picked alone, follows the same class 1,
  always-refuse and opt-out rules as `{PASSWORD}`; a computed code may go into a
  visible `AXTextField`.
- Matching is automatic: with no rule, an entry whose URL site name or title
  matches is listed as a title-only weak hint, marked unverified, with no row
  preselected, and never types silently. A pattern that is only `*` is refused. There is no regular
  expression anywhere in the matcher.
- The "Associate this window with..." flow: a rule made on this device is
  reviewed on this device at once, is not trusted, and undo removes it. A rule
  with a field key is reviewed under a different digest from the same rule
  without one.
- The sequence parser accepts the medium set and refuses `{INSERT}`,
  `{CAPSLOCK}`, a repeat count, `{CLEARFIELD}`, a Ctrl, Alt or Command
  modifier, a reference placeholder and a regular-expression placeholder.
  `{DELAY X}` and `{DELAY=X}` over their caps are refused.
- Shortcuts: each action's shortcut opens the card with that action's row chosen
  and types nothing before a pick, and the entry is preselected only under the
  rule of section 1. Two rows with the same shortcut are flagged.
  A recorded shortcut with no Command, Control or Option is refused. A clash
  with the shipped table warns and does not block. Reset restores the default.

Also: **no clipboard**: a test with a clipboard watcher sees no change at all.
**No network**: a type makes no connection. **No logs**: the secret, the typed
text, the window title and the app name appear in no log, no argument and no
crash report (`No secrets in the repo, in logs or in argv`).

### Gates

`scripts/verify iterate` while building, `scripts/verify fast` before saying
it is done, with measured numbers and screenshots of the chooser and the prompts
from a real build, attached to the issue.

## Rejected so far

- **Typing at once with no card, or a separate "wait for one key" step.** kayg's
  answer 3 makes the glass card the one press behaviour, in every preset.
- **Building the Linux interface now.** kayg's answer 5: Linux is later, and its
  text stays as the plan of record.
- **Showing a secret value in the card.** Values stay masked (a default to confirm with kayg, section 6).

- **Clipboard fallback.** Never.
- **A silent desktop secret-store key** (the Linux option that kept an unprompted
  seal key in the desktop's secret store). A silent key proves no person is
  present, so it would re-open a locked app without a tap. Any program of the
  same user can also read that store with no prompt, so it would expose every
  ordinary vault to every same-user program. Removed.
- **The browser tab as an unlock or an answer for another program.** The server
  serves the tab (D491). Only the extension, over native messaging with the peer
  checked, and never a vault key.
- **`/dev/uinput`.** Needs privilege and types system-wide.
- **Acting as the person's input method on Wayland.** Fights a real one.
- **The capture helper typing.** Sends the secret across a process boundary.
- **An event tap for the shortcut on macOS.** Needs Input Monitoring and sees every key.
- **Title-only matching, and trusting the app name or the X11 class.** A page or
  a client can write its own.
- **A list of apps whose titles are trusted, or trust for a whole browser or
  terminal.** No list keeps up with every app, and one trusted browser rule would
  cover every page. Trust is per exact (app, title pattern) rule, on this device.
- **A "reviewed" or "trusted" flag stored in the vault or synced.** An import, a
  share or the server could set it. Marks live in local device state only.
- **Regular expressions, commands, repeats and launcher or window-switching keys
  in a sequence.** A hostile or imported entry becomes a risk.
- **Syncing the shortcut and the auto-type on/off switch.** A hostile server could
  flip them. The preset itself is per device (D503) and applies to auto-type like
  every other fill.

## Considered and rejected

No finding is rejected. Neon's r1 findings 1 to 17, r2 findings 1 to 12, r3
findings 1 to 8, r4 findings 1 to 6, r5 findings 1 to 6, r6 and r7 were
each checked against the code and the sources they cite (the `Input.swift` line
numbers were re-read, the presets paper's seal-only mode and the extension
sign-in note were read at their current heads), and each is applied. Where the
text differs from a suggested fix, it is stricter or a refinement, not a
rejection:
- Shift stays in the sequence language (r1 finding 5), and the Linux native
  channel carries the fields a sequence names in every preset, not only in
  Careful (r1 finding 7).
- r2 finding 1 asks that the auto-type program check the bridge's parent is an
  expected browser binary. That is applied, and r3 finding 1 corrected my first
  refinement: a shared launcher (the portal, the native-messaging proxy,
  `flatpak-spawn --host`) is never put on the list, because any same-user
  process can use it. A bridge behind one gets no origin trust and no silent
  typing, and the person confirms locally (section 5).
- r3 finding 7 asked to match the presets paper at `jsec-presets-r22`
  (`1b4c050869`). Its seal-only mode was withdrawn for presets r23, and kayg's
  later answer made presets per device (D503), so section 1, section 5 and
  question 4 now say the extension's preset is its own and name the
  stolen-laptop gap.
- r4 finding 2 offers two ways to treat a shared launcher (accept without trust,
  or refuse). Section 5 takes the first and names the second as the stricter
  alternative. Before Linux 6.5 it takes the first of the two offered options
  (no origin trust and no silent typing), not the second (a stated residual).
- r5 finding 1 is applied with the owner's simplification: the bridge no longer
  checks the auto-type program's executable (its `PR_SET_DUMPABLE=0` makes that
  read fail). The softer summary written then, that the same-user socket-replacement
  limit is bounded by the extension's own rules, was too soft. Neon r6 corrected
  it, and section 5 now says plainly that in Relaxed and Balanced a same-user
  process posing as the program can match and release with no prompt while a
  vault is unlocked, and lists what the extension does enforce.
- kayg's answers 3, 4 and 5 (the glass card, window and tab associations, Linux
  later) are folded into sections 1, 4 and 5 and the question list. The card
  replaces the earlier "type at once or wait for a key" question and the
  separate confirmation step: the card is the confirmation. I read "unless the
  preset already allows that" as: no preset allows typing without the card, so
  an association only reorders and preselects. That reading is stated in section 1
  for kayg to correct. Rules are stored in the vault with a per-device review mark,
  not as raw text in local state, because local state never holds a title
  pattern.
- r8 is applied. The Linux-only findings are deferred and marked later, and the
  paper does not grow for them. Two choices to flag. The action shortcuts
  (type user name only and so on) choose a row inside an entry and never skip the
  card, and the entry is preselected only under the one preselection rule, which
  is stricter than the batch-2 text. Making an association from the card does not
  mark it trusted unless the person turns on "Preselect this next time", so a
  plain rule lists the entry first with nothing preselected.
- r6 is applied in full: the three-way password classification replaces the bare
  per-entry opt-out, the vault id is bound into the match and release
  challenges, section 7 matches section 5, and the build items are listed with
  fail-closed defaults. r7 findings (the socket paragraph, the match metadata,
  the second-password vault, the stolen-laptop wording) are applied too.
- r5 finding 3 is applied with a fourth digest domain for the opt-out and no
  opt-out for a visible text field.
- r4 finding 5's note that a request id is needed in Relaxed and Balanced is
  applied as asked: a fresh one for every match in every preset.
- r2 finding 6 asks to measure whether `Deactivated` fires after all modifiers
  lift. Until measured, the text states the residual and the cap, as asked.

## Sources

- KeePassXC documentation, [Auto-Type](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/AutoType.adoc),
  [placeholders and actions reference](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/Reference.adoc)
  and [keyboard shortcuts](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/KeyboardShortcuts.adoc)
  (the sequence comparison and one shortcut data point; read from the raw files
  on the develop branch, 2026-12-11).
- Apple, [Mac keyboard shortcuts](https://support.apple.com/en-us/102650) and
  [Keyboard shortcuts in Terminal](https://support.apple.com/guide/terminal/keyboard-shortcuts-trmlshtcts/mac)
  (the default shortcut check; read 2026-12-11).

- xdg-desktop-portal, [Remote Desktop](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html)
  (keyboard input, `ConnectToEIS`, `persist_mode`, `restore_token`; read 2026-12-11).
- xdg-desktop-portal, [Global Shortcuts](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.GlobalShortcuts.html)
  (the trigger is a preference; the portal tells the app the real one; read 2026-12-11).
- KeePassXC, [Wayland Auto-Type pull request](https://github.com/keepassxreboot/keepassxc/pull/13359)
  and [auto-type documentation](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/AutoType.adoc)
  (Wayland needs both portals; no focused-window tracking; the chooser appears
  when the title is not available; read through a search summary, not the full pages).
- Apple, Technical Note TN2150 and the Quartz Event Services reference, as
  cited by the [Electron secure keyboard entry pull request](https://github.com/electron/electron/pull/20678);
  [1Password forum, Secure Input blocking other apps' event taps](https://www.1password.community/1password-at-work-58/secure-input-blocking-other-apps-event-taps-25015);
  [Enpass forum, Secure Event Input stays on while locked](https://discussion.enpass.io/topic/32258-secure-event-input-stays-on-system-wide-the-whole-time-enpass-is-locked-6126/);
  [snippet tool report that Secure Input suppresses synthetic keys](https://github.com/vorssaint/vorssaint-utils/pull/1205)
  (a third-party claim, not Apple's).
- Neon's strict review r2 of this paper (#888, 2026-12-11), which is also the
  source for the portal signal sender rule, the private Accessibility call, the
  unwipeable browser strings on the Linux path, and what libfido2 and
  authenticator-rs reach. Measured by the build job where it says "measure".
- Neon's strict review r1 of this paper (#888, 2026-12-11), which is the source
  for the libei 1.6 text interface, the X11 client-id query, the freedesktop
  secret-store model, the XWayland input bridge and the portal registry attack.
  Those are **not checked by this paper** and are measured by the build job.
