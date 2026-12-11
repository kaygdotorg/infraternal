# How password managers present unlock and lock policy

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Research for #830 (JSEC-PRESETS), written on 2026-12-11. It feeds the design
in [docs/design/secrets-unlock-presets.md](../docs/design/secrets-unlock-presets.md).
This is documentation, so it names products. Code never does.

kayg asked two things (2026-12-11 11:19 IST): that how often a vault asks to be
unlocked becomes one setting with a few named presets ("balance, strict or
convenient"), and that we look up how others do it. This note answers the
second question. Every claim carries a URL and the date it was fetched. Where a
page could not be fetched or says nothing, the note says so instead of
guessing.

## The short answer

1. **1Password really does have named presets.** They are called Convenient,
   Balanced and Strict, they are called the "App unlock preset", and they are
   per device. It is the only product in this survey that bundles unlock
   policy into named presets. kayg's three words are 1Password's three words.
2. Everyone else offers loose knobs: a timeout, a timeout action, a PIN, a
   biometric switch, a "lock on sleep" switch. Nobody else bundles them.
3. Two products have a second, typed secret that sits on top of the sign-in
   (Proton Pass "extra password", Bitwarden "master password re-prompt" per
   item). That is the closest thing to our 2FA vault with its own password.
4. No product in the survey separates one-time codes into their own protected
   vault by default. Apple Passwords, Bitwarden, Keeper and 1Password keep a
   code inside the same item as its password. That is the gap kayg wants the
   nudge to close.

## What each product offers

### 1Password

Fetched 2026-12-11.

- **Presets exist, dated by the vendor's own blog to 2025-11-12** (the post
  linked below under "The three presets"). The support page says: "App unlock preset: Select Choose
  preset to view presets that will automatically configure the following
  settings. You can preview changes before you select a preset or choose to
  keep your existing settings."
  Source: https://support.1password.com/unlock-auto-lock/ (published
  2026-10-29 by the page).
- **The three presets, in the vendor's words.** "Convenient: 1Password locks
  and unlocks automatically with your device. Balanced: Unlock 1Password once
  every 8 hours, then it unlocks with your device. Strict: 1Password locks
  whenever it's not in use, and you'll need to unlock it each time you return."
  Source: https://1password.com/blog/a-simpler-way-to-unlock-1password
- **Each preset is a bundle of ordinary settings.** The blog says "each preset
  can be easily adjusted in the 1Password app" and the Security page "shows the
  options within each preset". So a preset is a shortcut over the knobs, never
  a replacement for them.
- **Presets are per device and do not sync.** "Presets and security settings
  are specific to each device. That means you can choose different security
  preferences for your laptop, tablet, or phone." Same blog post. The support
  page repeats it: "Your unlock and auto-lock settings aren't synced between
  devices".
- **Presets differ by platform.** The blog: "On mobile ... will only unlock
  automatically if you've accessed it within 10 minutes of your last unlock.
  Security presets vary across platforms". The device-unlock page confirms the
  10 minutes window on iPhone and iPad: "1Password will start to unlock with
  your device for 10 minutes after you use a separate unlock method".
  Source: https://support.1password.com/device-unlock/
- **The knobs under a preset (Mac).** Touch ID or Apple Watch unlock, "Require
  account password" after a set time, "Unlock with device", "Lock when device
  locks or sleeps", "Lock after the device is idle for". On iPhone: Face ID,
  "Unlock with device passcode", "Require account password", "Lock when device
  locks", "Auto-lock on exit". Source: the support page above.
- **The browser extension has its own, smaller set, and it also has the app
  unlock preset.** Idle minutes, lock on sleep, and "When you quit your
  browser, 1Password will always lock." The business-admin page says the
  presets are offered "in the 1Password apps and browser extensions". With the
  desktop app connected, the extension follows the app's settings. Same page.
- **A softer preset asks you to make a recovery code.** "If you choose a more
  flexible unlock option or turn off regular password confirmations, 1Password
  will prompt you to create a recovery code." Blog post. This is a good pattern:
  loosening comes with a safety net, not a scolding.
- **Presets are not in Business accounts yet.** "nothing will be turned on for
  Business accounts without admin consent". Blog post. An admin can force
  settings by policy and then the person "won't be able to change any enforced
  settings" (support page).
- **Clipboard.** A third-party settings guide reports that copied passwords and
  codes are removed from the clipboard after a fixed 90 seconds that cannot be
  changed. Source: https://onlinesecurityhub.org/1password-settings/ (a
  reviewer's site, not the vendor).
  We use this only as a data point for the clipboard clear time.
- **What the presets did to people.** The same third-party guide recommends
  Balanced for a personal laptop and Strict for a shared one, and warns that
  Convenient means "anyone who gets past your computer's lock screen also gets
  your whole vault". Reviewer opinion, same URL. A different site calls
  Convenient "usually the worst option" (snippet only, not fetched in full):
  https://snippets.therealvan.com/1password-apple-password/ . The pattern:
  people read "Convenient" as the careless choice, which is a naming problem.

### Bitwarden

Fetched 2026-12-11. Source: https://bitwarden.com/help/vault-timeout/

- **Two separate knobs: timeout and timeout action.** The page defines
  "session timeout" (also "vault timeout") and "session timeout action".
- **The timeout list differs by app.** Web app: a time, "On browser refresh",
  custom. Extension: "Immediately", a time, "On system lock", "On browser
  restart", "Never", custom. Mobile: "Immediately", a time, "On app restart",
  "Never", custom. Desktop: a time, "On system idle", "On system sleep", "On
  system lock", "On restart", "Never", custom.
- **The action is Lock (default) or Log out.** Lock keeps the data on the device
  and unlock is possible offline with the master password, a PIN or biometrics.
  Log out removes the data and needs a full login with any two-step method.
- **"Never" carries a warning.** "The Never timeout option stores your
  encryption key unencrypted on your device, which may hinder security."
- **Browser quirks are spelled out.** Refreshing the browser locks the web
  app. Closing a tab logs the web app out. Closing the browser window times the
  extension out. On Edge, "On browser restart" does not work unless two Edge
  settings are off. This is a long list of platform footnotes, which is itself
  a lesson: the platform limits leak into the settings screen.
- **Synchronized unlock.** When connected, one app's timeout applies to the
  others.
- **PIN.** https://bitwarden.com/help/unlock-with-pin/ : unlock (not login) with
  a PIN of at least 4 characters; "Using a PIN can weaken the level of
  encryption that protects your application's local vault database"; five
  wrong tries log you out; "Require master password on browser restart" is on by
  default.
- **Per-item master password re-prompt.** https://bitwarden.com/help/master-password-re-prompt/ :
  for any item you can require your master password to view or edit it.
  The re-prompt covers viewing and editing an item. This note found no
  statement that it gates autofill on mobile, so it guards a screen, not a
  fill. The page is honest about its strength: "Master password re-prompt is not an
  encryption mechanism. This feature is an interface-only guardrail". This is
  the closest existing idea to our second-password vault, with the key
  difference that ours is real encryption (D24 exception).
- **No named presets.** The page has none.

### Proton Pass

Fetched 2026-12-11.

- **PIN and auto-lock.** https://proton.me/support/proton-pass-pin : a six digit
  PIN for the web app and the extension, with a choice of "an auto-lock
  duration"; "after three failed access attempts with the PIN you will be asked
  to log in again". "For Proton Pass mobile apps, access security is handled
  through your device settings."
- **Biometrics** in the extension: only on macOS and Windows, only in
  Chromium-based browsers, only with the desktop app and a paid plan. Same
  page. Another example of platform limits showing up as footnotes.
- **Extra password.** https://proton.me/support/pass-extra-password : an extra
  password of at least eight characters, needed "in addition to your Proton
  Account password" to open Pass. Setting it "logged out of Pass on all your
  devices". The page tells you to "choose a memorable one, as you won't be able
  to access your Pass account without it". Turning it off needs the extra
  password and signs you out everywhere. This is the nearest product match for
  "a second password on top of the first sign-in", but it covers the whole Pass,
  not one vault.
- **No named presets** on the pages fetched. The page https://proton.me/support/pass-auto-lock
  returned 404, so a dedicated auto-lock article was not read.
- Community threads (Reddit) say the auto-lock list is limited. They are users,
  not the vendor, and we did not rely on them.

### Dashlane

Fetched 2026-12-11. Source:
https://support.dashlane.com/hc/en-us/articles/17528711159570-Lock-Dashlane-when-you-re-not-using-it
(updated 2026-11-16 by the page).

- Manual "Lock" everywhere. Locked means "you can't access your data and
  autofill is off".
- The web extension can only be locked when the account has a Master Password
  and PIN or biometric unlock is on.
- iPhone: auto-lock timeout from 10 seconds to 10 minutes, or Never. Android: 5
  seconds to 15 minutes (15 minutes by default), or Never. A separate "Lock on
  exit" switch locks "whenever you leave it". Turning "Lock on exit" off needs
  your Master Password or Face ID.
- "Keep me logged in" on the web: 14 days if you tick the box. Source:
  https://support.dashlane.com/hc/en-us/articles/202699351-Keep-me-logged-in-to-Dashlane
  (search snippet only; the full page was not read).
- The older article on auto-lock and master password reprompt (article
  202625132) redirected to an unrelated import article when fetched, so it was
  not read.
- **No named presets.**

### Apple Passwords, Face ID and the device passcode

Fetched 2026-12-11.

- The model is "the device is the lock". Passwords opens with "Face ID or Touch
  ID, or enter your passcode"
  (https://support.apple.com/en-us/104955, from the search snippet; the page
  itself was not read in full).
- AutoFill on iPhone has one switch under Settings, Face ID and Passcode:
  "turn on Password AutoFill".
  https://support.apple.com/en-us/108411 (published 2026-10-26 by the page).
- On a Mac, Touch ID can "automatically fill in user names and passwords ...
  while using Safari and other apps"; it is one of the Touch ID uses you switch
  on or off. https://support.apple.com/guide/mac-help/use-touch-id-mchl16fbf90a/mac
- Verification codes live in the same entry as the password: "open Passwords,
  select All, and then select a website or app. Under Security, choose Set Up
  Verification Code...".
  https://support.apple.com/en-us/120758 (published 2026-06-05 by the page).
  So there is no separation of the factors.
- Not found: any timeout or named preset for the Passwords app. The pages
  fetched do not mention one, so this note makes no claim about it.
- How a keychain item is protected while the device is locked: the data
  protection classes (while unlocked, after first unlock, and the "this device
  only" variants).
  https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web
  This is what lets an AutoFill extension keep something between fills.

### Keeper

Fetched 2026-12-11.

- "Inactivity Logout Timer" that "automatically logs you out of Keeper after a
  period of inactivity", and a "Stay Logged In" switch that keeps you in until
  the timer runs out. "For security reasons, we recommend setting a reasonable
  logout timer duration when Stay Logged In is enabled." The master password is
  not stored on the device.
  https://docs.keeper.io/user-guides/tips-and-tricks/stay-logged-in
- An admin policy "Require Re-authentication (Master Password or biometrics)"
  with "Delay re-authentication after minutes of inactivity".
  https://docs.keeper.io/enterprise-guide/roles/enforcement-policies (search
  snippet only).
- A guide titled "Protecting TOTP Codes" exists. The part we read says Keeper
  helps you "store and autofill these TOTP codes". It did not describe any
  separate protection beyond the vault. Read from
  https://docs.keeper.io/user-guides/tips-and-tricks/protecting-totp-codes
- **No named presets.**

### Enpass

Not researched. Searching its support site returned nothing, so the note says
nothing about it.

## Platform facts that bound the design

- **A browser extension worker is short lived.** "After 30 seconds of
  inactivity" Chrome terminates it, and "design your service worker to be
  resilient against unexpected termination".
  https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle
  (fetched 2026-12-11). Anything it must remember has to go in storage.
- **Session storage is the place for secrets.** `storage.session` "is cleared if
  the extension is disabled, reloaded, updated, and when the browser restarts",
  by default is not exposed to content scripts, and holds 10 MB (Chrome 112 and
  later). Chrome recommends it for sensitive user data.
  https://developer.chrome.com/docs/extensions/reference/api/storage (fetched
  2026-12-11).
- **Alarms are the timer.** They keep running while the device sleeps, they do
  not wake it, and "any missed alarms will fire" on wake. The page's
  "unpredictable" caveat is narrow: it is about the `persistAcrossSessions`
  flag, which only exists from Chrome 150, and it does not describe alarms in
  general. The same page says an alarm "may have been delayed an arbitrary
  amount", so the time a fire arrives is not a promise. **Every read must
  therefore check the expiry time itself**; the alarm is cleanup, not the lock.
  Use one-shot alarms (`when`), never `periodInMinutes`: a repeating alarm
  wakes the worker for nothing. A period below one second "will not be
  honored" in `create()`, and the worker lifecycle page gives a 30 second
  minimum since Chrome 120. Our shortest timer is two minutes, so neither
  matters. https://developer.chrome.com/docs/extensions/reference/api/alarms
  (fetched 2026-12-11).
- **Neither session storage nor alarms react to sleep or a screen lock.**
  Session storage clears only when the extension is disabled, reloaded or
  updated, or the browser restarts. Alarms fire on time. The extension can
  listen to `chrome.idle.onStateChanged` for `locked`, which covers an OS
  screen lock but not a short sleep without one. On iPhone nothing deletes a
  keychain item when the screen locks. The design note's "Sleep and screen
  lock" says what that means.

## What works, what confuses, what we can do better

### Patterns that work

1. **Named bundles over a wall of knobs.** 1Password's three presets answer
   "how careful do I want to be" in one tap, and keep the knobs for people who
   want them. This is the pattern kayg asked for.
2. **A preview before the change.** "You can preview changes before you select
   a preset." The person sees the effect before committing.
3. **Per device.** A phone and a laptop are not equally likely to be stolen or
   left unlocked. Per device also means no server is trusted with the setting.
4. **Always lock when the device locks or sleeps.** 1Password, Bitwarden and
   Dashlane all have a lock on device lock, sleep or exit (pages above), and the
   third-party guide says there is "no good reason to turn this off".
5. **A safety net when you loosen.** 1Password asks for a recovery code when you
   pick a more relaxed option.
6. **Honest labels on weak options.** Bitwarden calls "Never" what it is and
   admits its re-prompt is "an interface-only guardrail".

### Patterns that confuse

1. **Platform footnotes on the settings screen.** Bitwarden's extension list
   changes with the browser (restart behaves differently on Chromebook, snap
   Firefox and Edge). Proton's biometrics need a desktop app, a Chromium browser
   and a paid plan. The platform limit is explained to the person instead of
   being handled for them.
2. **"Lock" versus "log out" versus "unlock" versus "log in".** Bitwarden needs
   a whole help article to explain the difference, and the choice between lock
   and log out is a second knob next to the first.
3. **Different words per platform.** "Lock after idle", "On system idle", "Auto-lock
   on exit", "Lock on exit", "Auto-lock time". Nothing is wrong with the
   behaviour, but the same idea has five names.
4. **Preset names that scold or sound careless.** "Strict" reads as a rule
   from someone else. "Convenient" reads as the careless option.
5. **A second password nobody explains.** Proton's extra password logs you out
   of every device when you set it and the page only says "choose a memorable
   one".
6. **One-time codes next to the password with no hint.** Apple, Bitwarden and
   Keeper put the code in the same entry. Nothing tells the person that this
   makes the code a second copy of the first factor.

### What we can do better

1. **One setting, three presets, and nothing else on the main screen.** Show the
   effect in plain times ("asks again after 15 minutes") instead of option
   lists. Keep per-surface knobs out of the first version.
2. **Handle platform limits for the person.** The extension, iPhone AutoFill and
   the Mac each hold an unlock differently. The preset says what the person
   feels ("asks every time", "asks after 15 minutes"), never how.
3. **Name the presets for the person, not for the product.** See the design note
   for the argument: Relaxed, Balanced, Careful, each with a line saying how
   often it asks.
4. **Never sync the setting through the server.** 1Password keeps it per device.
   In our model the server is untrusted (D491), so a synced preset would let a
   hostile server loosen it.
5. **Make the second password real encryption, and make it its own vault.**
   Bitwarden's per-item re-prompt is a guardrail and Proton's extra password
   covers everything. Ours protects one vault and cannot be bypassed by the
   interface (D24 exception).
6. **Be the product that nudges one-time codes into their own vault.** Nobody in
   this survey does. The nudge is friendly and rare.

## Where the facts came from and what we did not read

Fetched with a plain HTTP request or the Firecrawl scraper on 2026-12-11
between 07:39 and 07:42 UTC. Pages that failed or that we only saw as a search
snippet are marked above. Not read: Enpass, the Proton auto-lock article, the
Dashlane master password reprompt article, Apple's Passwords sign-in page in
full.
