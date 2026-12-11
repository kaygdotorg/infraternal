# Secrets: how often it asks, as one setting with three presets

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Design for #830 (JSEC-PRESETS), 2026-12-11, twenty-eighth round, after review 28. kayg answered every question
on 2026-12-11 (see "kayg's answers, 2026-12-11"), and **the body matches those answers.** The
latest answer makes the preset **per device** and removes all syncing of it (answer 16, D503).
Nothing is open, and one default is listed for kayg to confirm (see "What is still open"). **Nothing here is built.** It is the grill and the mockup D452 asks for; a build job
follows. Related work: #887 (the roster signing rule for save receipts), #888 (auto-type), #889
(vault templates) and #890 (fill-and-link).

Read first: [research/unlock-presets.md](../../research/unlock-presets.md) (what
other products do), `secrets-agents-cli-grill.md` rows 12 to 16 and Q12 to Q16
(the second password), D24 (the per-vault password exception), D28 (a fresh tap
for destructive actions), D151 (device keys), D432 (memory locking), D434 (post-quantum
by default), D452, D491 (the server is untrusted), D495, and `untrusted-server.md`.

## What kayg asked for

kayg's answers of 2026-12-11 11:19 IST, read by the orchestrator:

1. The passkey is the first factor and opens everything ordinary. Second-factor
   items (one-time codes, 2FA, recovery) live in a vault with a second
   password.
2. For one-time codes the default is a friendly nudge, with a one-paragraph
   "why", to keep them in a separate vault. No requirement and no scary warning.
3. How often things ask is **one setting with presets**: fewer unlocks, more
   unlocks, or unlock every time. "We need to design the UX in a very
   user-friendly way."

## What changed in round two

The round notes below are history: each says what a review found at the time. Where a note names a
question or an option that kayg has since answered, the answers and the body win. The question
numbers in these notes are the numbers of kayg's answers.


A strict review found that round one promised things the platforms cannot do.
The corrections that shape everything below:

- "Always lock when the device sleeps" cannot be enforced everywhere. The
  design now says what it can enforce, what it cannot, and asks kayg about the
  rest ("Sleep and screen lock").
- A passkey tap on every fill does not work in a browser toolbar pop-up, and
  iPhone AutoFill cannot run a passkey PRF for a self-hosted domain. Careful
  now uses two different unlocks ("Two kinds of unlock").
- A "derived key" was never one thing. The doc now names exactly which key each
  surface holds and what that does and does not save ("What is held").
- The second-password clock could outlive the passkey clock. It cannot now
  ("The clocks").
- A web tab cannot warn about its own untrustedness, so no part of the design
  relies on that.

## What changed in round three

The second strict review found five more things that could not be built as
written. They shape the text below:

- **The extension cannot run the passkey.** *(Wrong. Round five withdraws it; see
  "What changed in round five".)* Round three claimed that a page on a
  `chrome-extension://` or `moz-extension://` origin cannot run a passkey ceremony for a
  self-hosted server's domain, and so removed the "dedicated extension window".
- **"What is held" is corrected to the real key chain**: the passkey (or a device
  key) opens the account key; under that account key sit the vault wraps, and each
  wrap opens one vault's key. A vault with a second password also needs a value made from the typed password (round four: the stretched key, not a hash).
- **The clocks have a rollback check** that a clock set back after expiry cannot
  bypass, and the write-time rule is separate from the read-time rule.
- **On the iPhone, Face ID on every fill was the proposal** in every preset
  (option b). kayg overruled it in round eleven: see "iPhone AutoFill".
- **Two shared parts changed in `packages/ui`**: the confirmation stacks its
  actions on a phone, and a key and value row that is a sentence is now inert.

## What changed in round four

The third strict review found these. Each shapes the text below:

- **No classical wrap on the server (D434).** A server-stored wrap of the account key under
  a device key is classical only, and a harvest-now-decrypt-later attacker could open every
  vault. The device key now seals the account key **on the device only**, as a
  `DeviceLocalSeal`, and nothing about it is sent to the server ("Two kinds of unlock").
- **Tightening clears every hold on the surface, unconditionally.** The clamp is defence in
  depth, not the mechanism (clock rules 1 and 7).
- **Loosening and clock rollback.** A hold keeps the window it was created with. The
  extension keeps a wall-time high-water mark, and the web tab checks two clocks.
- **The hold of a vault with a second password no longer keeps a password hash.** Under KDBX 4.1 that hash is
  unsalted SHA-256, so holding it would let a thief skip Argon2id. The hold keeps the
  Argon2id output instead ("What is held", question 4).
- **The extension never trusts the server-served tab to loosen.** Question 2 and clock
  dependencies on U22 are stated the right way round.
- **The iPhone holds nothing for ordinary vaults**, and the lockout, boot id and AutoFill
  sandbox cases are named.

## What changed in round five

A fourth strict review and a check of the platform docs found these. Each shapes the text
below:

- **The round-three claim about the extension was wrong, and round five says so plainly.**
  Round three said an extension page cannot run the account passkey and withdrew the
  "dedicated extension window" on that basis. Since Chrome 122 and Firefox 150, an extension
  page may call `navigator.credentials.get()` with `rpId` set to any domain its host
  permissions cover. The `clientDataJSON` origin is then the extension's own origin
  (`chrome-extension://<id>`, or Firefox's stable `moz-extension://` address). The PRF output
  does not depend on the origin. So **the extension's own window runs the account passkey with
  PRF and opens the account key with no server-served tab**, which satisfies D491 and needs
  neither U22 nor U16. The dedicated extension window is back, and it is the recommended
  Careful and loosening confirmation (questions 3 and 10). Sources: the MDN page "Use Web
  Authn API in web extensions" and Firefox bug 1956484.
- **The limits of that, written down honestly** (see "Two kinds of unlock"): a service worker
  cannot show the prompt, so it has to be an extension page or window; a Firefox pop-up closes
  when the prompt opens (bug 2026687), so Firefox uses the extension's own tab or window; our
  host permission for the server's origin is optional and granted at run time, and **nobody has
  measured whether a run-time grant counts**, so that is a build-job measurement and not a
  fact; and a server that checks an assertion from the extension must allow the extension's
  origin, while a PRF-only unlock needs no server check at all.
- **A sliding clock really slides.** A and B were clamped against `created`, so in practice
  they were fixed. Each sliding hold now keeps `created_window` and `last_used` (clock rule 1),
  with a worked example for tightening, loosening, sliding and a rolled-back clock.
- **Question 4 states its costs properly**: 24.0 ms is the whole native open, 26.5 ms is
  Argon2id alone in Safari's engine, and 26.8 MiB is the native process peak. A held open with
  no Argon2id and memory on a real iPhone are still unmeasured.
- **The device seal stays on the device**, and a silent browser key cannot be a Careful
  unlock or a loosening confirmation. Only the extension's passkey, a native app's Face ID or
  Touch ID, or a tab's passkey can. A silent key may back only the Relaxed and Balanced holds.
- **Smaller corrections**: no AutoFill item for clock B; a held fill of a vault with a second password skips the 19 MiB
  Argon2id while an ordinary vault still pays its own 1 MiB open; question 2 is plain words;
  a changed Face ID enrolment also ends the device seal's key.

## What changed in round six

A fifth strict review found these. Each shapes the text below:

- **The extension's own passkey window has written invariants and tests** ("Invariants for the
  extension's passkey window"): who can open it, how long the secrets live, how a loosening
  confirmation is bound, and the accepted risk of another installed extension asking for the same passkey.
- **The account key comes from the passkey's `AccountKeyWrap`**, which the server stores; only the
  device-local seal never touches it. The standalone extension has no authenticated way to fetch
  its wraps and vaults today, and the doc lists the options and costs.
- **Smaller corrections**: the loosening wording, `created_window` and `last_used` in the
  extension's records and tests, six refusals in clock rule 4, the fill prompt's exact words, and
  alternatives for questions 5 and 6.

## What changed in round seven

A sixth strict review found these. Each was checked against the code before it was fixed.
Each shapes the text below:

- **A loosening tap is proved by a signature, never by a PRF unwrap.** PRF is
  HMAC(credential secret, salt); it does not depend on `clientDataJSON` or `authenticatorData`.
  Opening the `AccountKeyWrap` shows the credential was present, not that it signed this
  challenge, origin, `rpIdHash` or the UP and UV flags. The loosening ceremony now asks with
  `allowCredentials` and **no `prf` extension**, so it does not load the `AccountDek` either, and
  the window always verifies the signature against a credential ID and COSE public key pinned at
  pairing. Neither `/auth/wraps` nor `account-summary` returns a public key today (checked:
  `wraps.rs` returns kind, key id, wrap, PRF input and the recovery wrap version; `account-summary`
  returns a passkey count), so pinning is a contract addition.
- **The scoped read key is a bearer route, not a cookie route.** An extension request carries
  `chrome-extension://<id>` or `moz-extension://<uuid>` as its `Origin`, never the public origin,
  so "keeps the origin rule" would have refused the extension itself. The new read follows the
  bearer and CLI routes of `contracts/keywrap.md` lines 79 to 80: no cookies, a non-public or
  absent `Origin`, `Authorization: Bearer`, passkey wraps only. Cookie `/auth/wraps` keeps its
  exact-Origin refusal. What a stolen key reveals and how it dies are written down.
- **The storage-spy test is split by preset**, because under Relaxed and Balanced the hold *is* the
  vault key. Pending intents and the 120 second loosening record move to `storage.session`,
  because an MV3 worker dies after about 30 seconds idle while the passkey window is open, and
  `TRUSTED_CONTEXTS` is set on worker init and before writes, not only on start-up.
- **Firefox's `moz-extension://<uuid>` is random per installation**, so allowing an extension origin
  on the server means registering each install. Question 2 now has an explicit sub-choice for the
  three fetch paths, with costs, a recommendation and the contract change each needs.
- **Question 3 says plainly that the platform capability exists whatever the answer is**: what
  option (a) adds is habit, and using the PRF output also needs the account's wrap.

## What changed in round eight

A seventh strict review found that every remaining problem sat in how the extension proves who
it is: pinning the passkey's public keys so a hostile server cannot swap them, the signature
algorithms the server enrols, the exact assertion checks, the scoped read key's real lifetime and
its route controls. The same pieces are what #801's extension approver needs, so they moved out
of this design into one extension-auth design owned by #801. Here they appear as a single line,
"depends on the extension-auth design (#801)", and question 2(b) is marked the same way. The
round-seven text on signatures, pinned keys and the bearer route above is history; the #801
design supersedes it. Four stale lines were fixed too.

## What changed in round ten

A ninth strict review of presets proper found no P1. I fixed these myself, and each one was checked
against the doc and the preview:

- **A short sleep in Careful.** The threat table now says the Mac app clears on sleep through its
  listeners; only a web tab stays open until its next check.
- **Clock C has its own one-shot cleanup alarm in the extension**, set once at `stored_c`. An idle
  hold of a vault with a second password therefore no longer leaves the transformed key in `storage.session` until B ends. A web
  tab drops the same part when C ends. The tests cover C ending while A or B is still open.
- **The no-passcode wording is the preview's one line**, and AutoFill offers "Open infraternal".
- **The Mac keychain items set `kSecUseDataProtectionKeychain`**, because the file-based keychain
  ignores `ThisDeviceOnly`.
- **Smaller fixes:**
  - clock rule 6 names Balanced and Careful's clock A;
  - the intent sweep is a one-shot alarm, with exclusive-deadline tests;
  - the Firefox fallback says how the window gets its intent without storage or the URL.
- **The fill target, after five more strict reviews of that part alone.** A fill goes to the exact
  origin, frame and document the gesture named. A subframe's origin comes from its own frame. On
  Chrome a subframe is bound to a `documentId` the browser vouches for, through a one-shot ping
  that finishes before the intent exists. Firefox, which had no `documentId` until Firefox 153, re-reads the frame's address (round eleven; round twelve changes this). The top-level page is checked
  against the origin it had at the gesture. The content script checks the origin synchronously
  before touching the page.
- **The extension-auth design is decided (#801, kayg, 2026-12-11)**, so the lines that said
  "depends on" now name what was chosen. The keys are pinned in a sealed list, with a pairing
  note checked at the first unlock. Existing passkeys each prove themselves once. Fetches use a
  scoped token plus a per-request proof. The extension re-pairs at the token's hard end. A
  loosening tap is one passkey signature, checked on the device against the pinned key.

## What changed in round nine

An eighth strict review of presets proper found these. Each was checked against the code and
the preview before it was fixed; none needed a product change. Extension-auth text stays with #801.

- **The device key and its seal have storage bounds** ("Two kinds of unlock"): a `ThisDeviceOnly`,
  non-synchronizable key; a seal that is a `ThisDeviceOnly` keychain item or a backup-excluded file;
  the same on the Mac; and no passcode means no key, which ends Careful's AutoFill unlock too. The
  stale "needs U16" line now says what is missing: the Apple Keychain wiring.
- **The version floor is raised only after the envelope verifies**, with a rollback test and a
  forged-generation test.
- **A loosening needs two more properties from #801**: a key path a hostile server cannot swap, and
  user verification. The 120 second record's exclusive deadline, clock-rule-5 refusals and
  consume-once rule are back in presets.
- **A backwards clock step wipes every hold and pending record, then resets `last_seen_wall`**, so
  a corrected clock costs one unlock instead of refusing fresh holds.
- **The Mac AutoFill text matches the preview**; clock C's end is stated for the apps and
  the extension; the threat table's Careful cells and the `performance.now()` sleep limit are fixed.
- **Smaller**: `created_window` is clamped on every sliding write; the Firefox fallback must also
  refuse content-script writes; pending intents have a 60 second life; the spy test covers the raw
  second password and its hashes; questions 3 and 5 say more.

## What changed in round twelve

*Withdrawn in round twenty-four: this round, and rounds thirteen and fourteen, are about the synced
preset record, which no longer exists (answer 16, D503). They stay as history.*

A strict review (r20) of the synced preset found these. Each was checked against the extension
sign-in design (#801) and the roster design before it was fixed:

- **A one-way `PresetsKey`** opens the preset record, so a tightening that arrives during a hold
  needs no tap (finding 1).
- **The extension cannot check signatures yet**, and no web tab signs. The signer set, the
  encrypt-then-sign order, the AAD, the signature domain and the digest are written down, and a
  tightening is applied at once and signed at the next unlock (finding 2).
- **A new device has a floor from its pairing**, and the "keep the first record" rule is gone:
  the server does compare-and-swap, and two records with the same version make a device fail safe
  to the stricter preset (findings 3 and 4).
- **Firefox 153 adds `documentId`**, which is an owner question (finding 7).
- **The per-vault switches have loosening and tightening rules**, the floor and the applied preset
  are separate, and the threat framing of a synced loosening is corrected (finding 8).
- **The first build's clock rules are split from the second's** (finding 9), and the header, the
  iPhone AutoFill wording and the stale "Proposal" lines are fixed (findings 10 to 12).

## What changed in round thirteen

A strict review (r21) of the synced preset found these. Each was checked against the extension
sign-in design (#801, r8) before it was fixed. **Round fourteen withdraws the parts marked
"withdrawn".**

- **Seal-only mode had anti-replay rules** (Neon r21, P1-1). *Withdrawn in round fourteen: the
  extension no longer takes any synced record, so there is nothing to replay.*
- **The pairing note carries the floor's content**, so the extension's starting preset can be
  computed and withholding or a compare-and-swap race cannot leave it looser than the approver
  knew (P1-2). A valid note gives the stricter of Balanced and the floor; a missing or failed note
  gives Careful; an account with no record yet gives Balanced. A re-pair never lowers anything
  (D502). *Withdrawn in round twenty-four.*
- **`applied_preset` is persisted state that only gets stricter by itself**, and
  `pending_local_tightening` is a per-field delta (P1-3).
- **`PresetsKey` has its derivation, lifetime and storage written down** (P1-4). *Round fourteen:
  the extension no longer holds it; only the apps and a web tab do.*
- **Signing a tightening has a button, a fetch-then-sign order and a rule for a lost race**
  (P2-1). The record binds `deployment_id` and `parent_digests` (P2-2).
- **The first build's clock split covers Mac AutoFill and vaults with a second password** (P2-3).
- **Approvers are iPhone and Mac apps only**, never the web (D501). The old "web-served approver"
  limit is now the D498 limit: hostile server-served web code holding `AccountDek`.
- **Smaller fixes:** the leftover Firefox line, "any tightening" in the iPhone test, and the open
  questions grouped by importance (P3).

## What changed in round fourteen

A review (Neon r22) found three P1, four P2 and three P3, nearly all in the extension's "seal-only
mode": the interim way it took synced records without being able to check who signed them. After
22 rounds of edge cases in a mechanism that exists only because the extension cannot verify
signatures yet, the orchestrator ruled to remove it instead of hardening it. What changed:

- **Until the extension has its roster anchor, it accepts no synced preset record at all**: no
  tightening and no loosening. Gone: `local_override_version`, the last-seen counter, the
  seen-digest sets, the equal-version digest sets, the "Verify on your other device" refusal and the
  extension's `PresetsKey`. This makes Neon r22 P1-1, P3-2 (for the extension) and the seal-only
  parts of P1-2 moot, and with them the extension's storage-spy exception.
- **The extension's presets change in two ways only:** a local change in the extension, and the
  pairing note's own sealed content at a pairing or re-pair unlock, applied as the stricter of the
  two per field (P1-3). A looser note is offered once, at that unlock, only for a note newer than
  anything the extension has stored, and needs a local tap whatever question 1 decides.
- **The gap is written down plainly** (see "The extension takes no synced setting yet"): a stolen
  laptop's extension is not tightened remotely before the anchor stage. kayg is asked whether to
  build the anchor before launch (question 2).
- **The apps' signed sync, fixed** (Neon r22 P2 and P3): the `parent_digests` set (P2-2), the
  roster-key tap and the pending delta's storage and per-field clearing (P2-3), the stolen-key
  wording (P3-1), the garbled sentence and the stale history note (P3-3), and the two test lines
  (P2-1). The stale request block for #801 (P2-4) is replaced by the exact list of edits the paper
  still needs.

## What changed in round twenty-four

kayg answered the question of whether a loosening that arrives by sync needs a tap on each device
with: "that would be extremely annoying, make the preset per device then" (answer 16). That
supersedes answer 14, "Synced, signed" (D503). After many rounds spent on the synced record,
the answer removes the whole mechanism instead of tuning it, because every round kept finding
edge cases in code that existed only to keep copies of one setting in step:

- **Removed:** the synced, signed preset record, its `PresetsKey`, the roster-key signing tap,
  `verified_floor` as a synced floor, `known_head`, the conflict set, `conflict_base`,
  `conflict_overflow`, `unopenable_seen`, `parent_digests`, compare-and-swap, the pending delta,
  the pairing note's preset content and `preset_floor`, the per-field merge at pairing and re-pair,
  and the looser-note offer. The note carries no preset
  content and never changes a preset, but it still gates the key pinning of the sign-in design
  (#801), which the extension's loosening check needs.
- **Kept:** each device chooses its own preset and its own per-vault "Ask every time" switches. A
  new device starts on Balanced. Loosening needs that device's own passkey tap or Face ID, and
  tightening clears the affected holds at once.
- **Firefox 153 or newer** is the extension's minimum (answer 17). `documentId` binds frames, and
  `webNavigation`, its install warning and the address-check fallback are gone.
- **Stated plainly:** a stolen device keeps its preset; the remedy is ending its sign-in, which
  does not clear a hold it already has.
- **Open:** one question, about the per-vault switch (see "What is still open").

## What changed in round twenty-eight

Neon's review r28 found that the approver's floors could be skipped, and one stuck state:

- **No vault opens before the pairing payload checks out** (DESIGN P2-1). The server relays the
  pairing payload, so a hostile server (D491) could drop or corrupt it, and if vaults still opened
  the approver's `vault_floors` would never apply. Now the extension **opens no vault** while the
  payload is pending, missing or failed, and at the first PRF unlock it verifies the payload and
  commits `vault_floors` **before** it verifies or opens any vault envelope. A recovery re-pair no
  longer clears anything at redeem: the clearing waits for that same first-unlock transaction, and
  happens only after the payload's nonce, AAD, digest and `vault_floors` all verify. If the payload
  is missing or fails, nothing in the floor or cache stores changes.
- **A floor store that is missing or unreadable** (DESIGN P2-2) refuses every vault, and a
  recovery re-pair cannot repair it (a normal IndexedDB transaction cannot create or read a broken
  object store), so it would loop. It now offers the confirmed reset, as does a recovery re-pair
  whose transaction fails. Per-vault partial loss (a known vault with no entry, or a corrupt entry)
  still goes through the recovery re-pair.
- **The residual, stated exactly** (P3-1): a stale approver leaves a vault at the approver's older
  floor, and only a vault the approver never opened falls back to `generation >= 1`.
- The proposed #801 Appendix B and C lines are updated to match, with one more Appendix B line
  (nothing opens until the payload verifies), and tests are added for each rule.

## What changed in round twenty-seven

Neon's review r27 found that clearing the floors left a rollback window, and that two recovery
paths went past what the sign-in design (#801) has decided:

- **The approver's floors** (DESIGN P2-1): after a recovery re-pair, a wipe or a reset, the
  extension used to pin each vault again at `generation >= 1`, so a hostile server (D491) could
  replay an older, validly sealed envelope and have it pinned. The same window exists on a first
  pairing. The approving device now puts its own per-vault floors, `vault_floors`, in the sealed
  pairing payload, and the extension takes `max(intact local floor, approver floor)` and never
  lowers an intact one. A stale approver, or one that never opened a vault, still leaves that vault
  at `generation >= 1`, as #801's stale-approver limit says. This needs an amendment to #801
  Appendix B; until it lands the extension ships with no partial-loss recovery re-pair, and the
  paper says why that default is sound.
- **Marked as proposed** (DESIGN P2-2): the reset and the partial-loss recovery re-pair, and the
  storage rows for floors and switches, go beyond #801 Appendix C r18. They are now exact proposed
  lines in "Proposed amendments to the extension-auth design", for the orchestrator to route to the
  #801 owner. This paper does not edit extension-auth.md.
- **"Known vault" defined** (DESIGN P2-3): a vault with cached ciphertext or a cached
  `VaultKeyWrap`, not merely a switches entry. A recovery re-pair clears both for every vault whose
  floor is lost, so no state loops back into the refusal.
- **Small fixes** (P3-1 to P3-3): the test list no longer says a store that will not open acts as
  Careful (it unlocks, verifies, signs and approves nothing), only `errSecItemNotFound` counts as no
  sign-in state, and the biometric route matches Measure item 7 (the empty title hides the OS
  button; the app shows its own "Use passkey").
- **Tests added** for the `vault_floors` maximum, the known-vault rule and the no-loop property.

## The one setting

**Settings, Secrets, "How often to unlock".** One choice card with three rows,
and under it a short list that says in plain times what the selected row means
on this device. It is the shared choice card (`choiceBlock`) and the shared key
and value list, so nothing new is drawn.

**The choice is per device** (kayg, answer 16, which supersedes answer 14, "Synced, signed"; D503).
Each device keeps its own preset, chosen on that device: the iPhone app, the Mac app, a web tab and
the extension each have one. **Nothing about it syncs and nothing about it is stored on the server.**
The per-vault "Ask every time" switches are per device too. Each device also keeps its own clocks
and its own holds, and a hold made on one device opens nothing on another. A new device starts on
Balanced, with no setup question (answer 12). See "Where the preset lives".

How far a stored preset can be trusted depends on where it is stored:

| Surface | Where the preset lives | Can a hostile server change it |
|---|---|---|
| Extension | The extension's own IndexedDB, as a non-secret setting | No. The server never sends it a preset, and its code does not run there. A content script runs in the page's origin and cannot reach the extension's IndexedDB (see "Where the preset lives"). |
| iPhone, Mac | The app's own storage | No. The server never sends an app a preset. |
| Web tab | The tab's origin IndexedDB | **Yes.** The server serves the page's JavaScript (D491, and the check that closes this is U22, which is not built). |

So in a web tab the preset is a convenience, not a guard. The doc says so in the
threat table, and the settings page does not claim more.

Moving to a **more relaxed** preset asks for a local confirmation and then says in
one line what changed: the passkey in a tab, in the extension's own window or in the Mac app (or Touch ID there),
and Face ID on an iPhone, never a message from the server-served tab (see "The loosening
confirmation"; kayg, answer 5). Moving to a **stricter**
preset needs nothing and takes effect at once: **tightening clears every active hold on
that surface unconditionally**, whatever its remaining time, so the toast "Anything held
was cleared" is literally true. On an iPhone that includes deleting the saved unlocks at
once (clock rule 7).

### Where the preset lives

kayg's answer, in their words, to the question whether a loosening that arrives by sync needs a tap
on each device: "that would be extremely annoying, make the preset per device then". So there is no
sync at all. This replaces the synced, signed record of earlier rounds (answer 14), with the
record, its key, its signatures, its floor and the pairing note's preset content (D503).

- **What a device stores:** the preset (Relaxed, Balanced or Careful) and its own set of per-vault
  "Ask every time" switches. Nothing else is needed: the clocks are fixed numbers per preset.
- **Where each surface stores it:**

  | Surface | Stored in | Notes |
  |---|---|---|
  | iPhone app | A file in a dedicated subdirectory of the app group container; `isExcludedFromBackup` is set on the **directory**, so the exclusion survives atomic rewrites of the file | iPhone AutoFill reads the same file. A restore to another phone finds none, and a phone with no sign-in state starts on Balanced. |
  | Mac app | A file in a dedicated subdirectory of `~/Library/Application Support/<app>/`, excluded from backup the same way. Never UserDefaults or Preferences | Mac AutoFill asks the open app, so it follows it. |
  | Web tab | IndexedDB of the tab's origin | Page code can change it, and so can the server's code (D491). Clearing site data or browser eviction resets the tab to Balanced; a store that will not open, or a record that cannot be read after a first start, gives Careful and is never read as empty. A convenience, not a guard. |
  | Extension | **The extension's own IndexedDB** (the `chrome-extension://` or `moz-extension://` origin) | **All** of this design's persistent extension state, all non-secret: the preset, the per-vault switches, the `rpId`, the per-vault `min_generation` floors, the cached vault ciphertext and the cached `AccountKeyWrap`. A content script runs in the page's origin and cannot reach this origin's IndexedDB, on either browser. **Nothing of this design goes in `storage.local`.** No Secrets secret is ever written to IndexedDB or `storage.local` (no vault key, no PRF output, no `AccountDek`; the spy test forbids all of them in both). |

  **Rules for the extension's storage.** `docs/design/extension-auth.md` Appendix C (#801, r18) owns
  where extension state lives and how it fails closed. This paper adds only its own items to that
  store: the preset and switches, and the per-vault `min_generation` floors. Appendix C r18 lists
  neither, and the reset and the recovery re-pair go beyond it; they are proposed amendments (see
  "Proposed amendments to the extension-auth design"), not decided here.
  - **Wiped or evicted** (all of it gone): the extension is unpaired, and the re-pair runs as a first
    pairing (D502, needs an approving device).
  - **Will not open** (`indexedDB.open()` fails): nothing unlocks at all. The extension verifies,
    signs and approves nothing, shows a storage error and writes no fresh state, and an open error
    is never read as empty. This is stricter than Careful.
  - **Partly lost** while paired: a missing or corrupt preset means Careful with a notice (the
    record is not touched until the person chooses).
  - **A known vault** is one with **cached ciphertext or a cached `VaultKeyWrap`** in the
    extension's IndexedDB. A switches entry alone does not make a vault known, and neither does a
    floor seeded from an approver's `vault_floors`.
  - **`min_generation`.** If the floor store is intact and readable but has **no entry for a vault
    that is not known**, that is the vault's first open: the verified envelope needs
    `generation >= 1` (never 0), and `min_generation = generation` is written only after the
    verified open succeeds. These are partial loss, and refuse to open that vault: an entry that is
    corrupt or below 1, or a known vault with no entry. A floor never defaults to 0. The refusal is
    per vault: the other vaults, with intact floors, keep working. **A floor store that is missing
    or unreadable while paired** is not partial loss: it refuses every vault, and because a normal
    IndexedDB transaction can neither create nor read a broken object store, a recovery re-pair
    cannot repair it; it offers the confirmed reset below.
  - **The approver's floors** (`vault_floors`, a proposed amendment to #801 Appendix B, below). The
    approving device puts its own per-vault floors, `[(vault_id, min_generation)]`, inside the
    sealed Q1b pairing payload. At its first PRF unlock after a pairing or a recovery re-pair, once
    the nonce, AAD and digest check out and **before it verifies or opens any vault envelope**, the
    extension sets each listed vault's floor to
    `max(intact local floor, approver floor)` in one IndexedDB transaction. **It never lowers an
    intact local floor.** A listed vault the extension has no entry for gets the approver's floor,
    so its first open needs `generation >= max(1, approver floor)`. Without this, a hostile server
    (D491) could replay an older but validly sealed envelope (generation 1, say) to an extension
    whose floors were just cleared or never existed, and have it pinned; that window exists on a
    first pairing too. **Until the payload verifies, no vault opens:** while it is pending,
    missing or failed, the extension opens no vault (as well as verifying, signing and approving
    nothing), so a server that drops or corrupts the payload cannot skip the floors; a failed or
    malformed payload changes no floor, and the way on is a fresh pairing. **What is left:** a
    stale approver leaves a vault at the approver's older floor, and a vault the approver has never
    opened falls back to `generation >= 1` (the same as #801 Appendix B's stale-approver limit).
  - **"Pair again" is always reachable** from the extension's own window or error banner, with no
    unlock, no vault open and no loosening check. It needs an approving device (D502).
  - **A recovery re-pair** (partial loss; a proposed amendment to #801 Appendix C, below) writes the
    `rpId` from the approved pairing and clears nothing yet. **Only at the next PRF unlock, after the
    pairing payload's nonce, AAD, digest and `vault_floors` all verify**, and in the same IndexedDB
    transaction that applies `vault_floors`, it clears every corrupt or
    below-1 floor entry, and the cached ciphertext and cached `VaultKeyWrap` of every vault whose
    floor is missing or was cleared, so none of those vaults is known any more. It keeps every intact
    floor, **keeps the existing preset and switches**, so a Careful is never loosened to Balanced and
    a missing preset stays Careful, and keeps #801's pinned-key floor if it is intact (#801
    Appendix B). If the payload is missing or fails, or the
    transaction aborts, nothing in the floor or cache stores changes, the vaults stay refused, and
    "Pair again" is still reachable; a recovery re-pair whose transaction fails also offers the
    confirmed reset.
  - **No state loops back into the refusal.** The refusal needs a known vault with no valid floor.
    After a recovery re-pair every vault either has an intact floor (kept), has a floor seeded from
    `vault_floors`, or is not known (its cache was cleared in the same transaction), and a vault that
    is not known with no entry is a first open, not partial loss. A vault becomes known again only
    by caching after a verified open, and that same open writes its floor first, in the same
    transaction as the cache. A switches entry never makes a vault known.
  - **Reset** ("Reset extension storage and pair again"; a proposed amendment to #801 Appendix C,
    below). The window offers it when the open keeps failing, when the floor store
    is missing or unreadable while paired, and when a recovery re-pair's transaction fails. It runs only after the person
    confirms, never on its own. It deletes the whole database, including #801's pinned-key list and
    floor, and the re-pair is a first pairing with an approving device; the approver's `vault_floors`
    seed the vault floors.
  - **Until those amendments land** (the fail-closed default; see "Proposed amendments to the
    extension-auth design"). With no `vault_floors` in #801 Appendix B, **the extension ships with no
    partial-loss recovery re-pair**: a vault refused for partial loss stays refused, and the only
    way back is a reset, or removing and reinstalling the extension, which Appendix C r18 already
    treats as a wipe. Either one is a first pairing, so every vault falls back to
    `generation >= 1`, and the reset's confirmation says so plainly. With Appendix C r18 as it
    stands, the reset button is not built either, and a store that will not open, or a floor store
    that is missing or unreadable while paired, stays on the storage error, which says to remove and reinstall the extension.
  - **Why that default is sound.** Partial loss and a store that will not open are local events. A
    hostile server cannot cause them, because content scripts cannot reach the extension's
    IndexedDB and the server writes nothing there, so it cannot open the rollback window when it
    likes. The window opens only after the person's own confirmed reset or reinstall, and it is the
    window #801 Appendix B already accepts for a first pairing, so the default adds no new exposure.
    A recovery re-pair without `vault_floors` was rejected: it would narrow the window to the lost
    vaults, but it would look as if re-pairing kept the protection while the server could still pick
    the envelope that gets pinned, and it needs the same Appendix C amendment anyway. Once
    `vault_floors` lands, the recovery re-pair is strictly better than a reset and ships.
  - `unlimitedStorage` is requested, and `navigator.storage.persist()` is called from an extension
    page (not the service worker). The build checks `navigator.storage.persisted()`.

- **First start, a missing value and a bad one.**
  - **First initialization:** a device with no sign-in state (the keychain lookup returns
    `errSecItemNotFound`; **any other keychain error fails closed to Careful and writes nothing**) writes `{preset: balanced, switches: {}}`
    at once, with no question (D503). The marker on an iPhone and a Mac is the **D151 device sign-in
    identity**: a `ThisDeviceOnly`, non-synchronizable item in the data-protection keychain. It is
    **never** the `DeviceLocalSeal` and never a `biometryCurrentSet` item. In the extension the marker
    is its paired keys.
  - **iPhone AutoFill only ever reads the preset file.** If the file is missing, unreadable or
    corrupt, AutoFill goes to Careful. It never initializes the file and never writes Balanced.
  - **A preset that goes missing after the device is signed in or paired** fails closed to
    **Careful**, with a notice, the same as a corrupt one. After an iOS reinstall the keychain
    identity survives but the file is gone, so the device falls back to Careful. Deleting the stored
    value must never loosen.
  - **Leaving a fail-closed Careful** for Balanced or Relaxed is a loosening and needs the normal
    confirmation. Only staying on Careful is written without one.
  - **The whole record is parsed and validated as one unit,** the preset and the switches map
    together. Any error means Careful for every vault, until the person chooses.
  - A web tab keeps no sign-in state of its own, so a cleared tab starts on Balanced again (see the
    table).
- **Tightening applies at once** on that device, with no tap, and clears every active hold on that
  surface (clock rule 7 on an iPhone). Turning one vault's switch ON is a tightening and clears that
  vault's hold at once.
- **Loosening needs that device's own confirmation** (answer 5): the passkey tap in a tab, in the
  extension's own window and in the Mac app (or Touch ID there), and Face ID on an iPhone. Turning one vault's switch
  OFF is a loosening and needs it too. It never extends an active hold (see "The loosening
  confirmation").
- **What an edited, deleted or rolled-back store can do.** On macOS an unsandboxed process running
  as the same user (local malware, out of scope: see "What each preset protects against") can edit
  the file to loosen **future** unlocks (deleting it alone fails closed to Careful, because the
  keychain identity remains). The
  confirmation guards against a walk-up attacker at an unlocked keyboard, and clock rule 1 stops a
  rolled-back store from extending an active hold: a hold keeps the window it was created with and
  is checked against the device's clocks (clock rules 1, 4 and 5).
- **A stolen device, said plainly.** It keeps whatever preset it had. Changing a preset on another
  device does not reach it. The remedy is ending its sign-in (for the extension, its key's hard end,
  D502), which stops it fetching anything new. **Ending a sign-in does not clear a hold the device
  already has, or a vault it has already cached.** Those stay usable until the hold's clock runs
  out, and a sliding hold stays open while someone keeps using it.
- **Which rules are vault data and which are the device's preset.**
  - **Vault data** (it lives in the vault and travels with it, sealed like the rest of it): the
    vault's optional second password and its key derivation settings, its template, its items.
    Those rules are the same on every device.
  - **The device's preset:** the three presets, their clocks, the holds and the per-vault "Ask
    every time" switches. They are about how often this device asks, not about the vault.
- **Clock rules are unchanged:** the windows are fixed numbers per preset, and the holds stay per
  device.

### Proposed amendments to the extension-auth design

**Proposed amendments to #801 Appendices B and C (routed by the orchestrator, not decided here).**
Three things above go beyond `docs/design/extension-auth.md` r18: Appendix B fixes the Q1b payload
to `(nonce, generation, digest)` (its line 124), and Appendix C says that a store that will not
open gets no fresh state written over it (its line 162) and lists no per-vault floors or switches.
This paper does not edit extension-auth.md. The orchestrator routes the lines below to the #801
owner and lifts them verbatim. Until they land, the fail-closed default in "Rules for the
extension's storage" holds.

**Appendix B, replace the Approver's second bullet with:**

```
  - seals `(nonce, generation, digest, vault_floors)` with AEAD under `AccountDek`, AAD `(purpose = "extension-pair-floor/v1", user_id, request_id)`, where `vault_floors` is `[(vault_id, min_generation)]`, the approver's own per-vault version floors (presets, #830; D491), one entry per vault it has opened, each `min_generation >= 1`;
```

**Appendix B, replace the Verification bullet that starts "Until then it holds nothing it trusts" with:**

```
  - **Until then it holds nothing it trusts:** only the API key and ciphertext. It unlocks, verifies, signs and approves nothing, opens no vault, and presets loosening is refused.
```

**Appendix B, add under Verification, after "It never lowers the floor.":**

```
  - **Vault floors:** at the same first PRF unlock, after the nonce and digest checks and before any vault envelope is verified or opened, the extension sets each listed vault's floor to `max(intact local floor, approver floor)` in one transaction. It never lowers an intact local floor. A listed vault it has no entry for gets the approver's floor. A malformed list, an entry below 1 or a repeated `vault_id` fails the whole payload closed, changes no floor, and refuses vault opens until a fresh pairing succeeds.
```

**Appendix B, in "Only an extension whose storage is gone (a reinstall, a wipe)", change the parenthesis to:** `(a reinstall, a wipe, or a confirmed reset)`.

**Appendix B, add under Limits, after "a stale approver, whose own floor is old;":**

```
  - a stale approver's `vault_floors` (leaves that vault at the approver's older floor), or a vault the approver has never opened (falls back to `generation >= 1` at its first open in the extension);
```

No v1 payload without `vault_floors` exists, because Q1b is not built yet, so the purpose string
stays `extension-pair-floor/v1`. If one ships before this lands, the amendment moves to `/v2`.

**Appendix C (a), replace the "Fails closed" bullet's second sentence with:**

```
If it won't open, the extension unlocks, verifies, signs and approves nothing, shows a storage error, and writes no fresh state over it; an open error is never read as empty. The only exit (and the exit if the floor store is missing or unreadable while paired, or a recovery re-pair transaction fails) is a reset the person confirms in the extension's own window ("Reset extension storage and pair again"), never automatic and never from a content script or a server message: it deletes the whole database, including the pinned list A and the floor `(generation, digest)`, and the re-pair is a first pairing (§2 residual: no floor; Appendix B `vault_floors` seeds the vault floors).
```

**Appendix C (b), add after the "Fails closed" bullet:**

```
- **Partial loss (presets, #830):** a vault is known when it has cached ciphertext or a cached `VaultKeyWrap`. A known vault with no floor entry, or an entry that is corrupt or below 1, refuses that vault until a recovery re-pair (other vaults with intact floors keep working). A floor store that is missing or unreadable while paired refuses every vault and offers the confirmed reset above. On a recovery re-pair, only after the Appendix B pairing payload verifies at the next PRF unlock (nonce, AAD, digest and `vault_floors`), the extension in one transaction clears the corrupt or below-1 floor entries and the cached ciphertext and `VaultKeyWrap` of every vault whose floor is missing or cleared, applies `vault_floors` (`max(intact local floor, approver floor)`, never lowering an intact one), and keeps the preset, the switches, and the pinned list A and floor `(generation, digest)` if intact. If the payload is missing or fails, or the transaction aborts, nothing changes and vaults stay refused.
```

**Appendix C (c), add to the storage table:**

```
| per-vault version floors `(vault_id, min_generation >= 1)` (presets, #830; D491); no entry for a known vault means partial loss, never generation 0 | IndexedDB |
| per-vault "Ask every time" switches (presets, D503) | IndexedDB |
```

### The names

kayg's words were "strict, balanced, convenient". The research found that
1Password uses exactly those three words and that people read "Convenient" as
the careless choice and "Strict" as a rule from someone else.

The names are **Relaxed, Balanced, Careful**, each with a one-line promise about how
often it asks:

| Preset | The line the person reads |
|---|---|
| Relaxed | Asks the least. Good for a computer only you use. |
| Balanced | Asks now and then. Good for most people. |
| Careful | Asks every time you fill. Good for shared computers and travel. |

On a phone the same lines say "phone" and "phones", never "computer". The preview
draws both.

kayg chose these names (answer 11).

### The clocks

Every preset sets three clocks. The list under the card shows them as plain
sentences, and the sentence says whether a clock is **sliding** (it restarts at
each use) or **fixed** (it counts from one moment).

| Clock | Relaxed | Balanced | Careful |
|---|---|---|---|
| A. The Secrets app locks | after 60 minutes without use | after 15 minutes without use | after 2 minutes without use (iPhone: when you leave the app) |
| B. A fill keeps the unlock (the extension and iPhone AutoFill, where there is no app in memory) | for 60 minutes without use | for 15 minutes without use | not kept |
| C. The second password is kept (as its stretched key, never the password or a hash) | for 15 minutes after you type it | for 5 minutes after you type it | not kept |

A and B **slide**. C is **fixed**. The words on the page are "after 15 minutes
without use" for a sliding clock and "5 minutes after you type it" for a fixed
one. Never one phrase for both.

**Build order.** The first build ships clock A (rules 1, 4 and 6) and, for the extension's pending
intents and loosening records, rule 5; it keeps nothing else between fills. The second build adds
clocks B and C, rules 2, 3 and 7, and every hold (see "What is built first"). The rules below are
written for both builds.

Rules that hold in every preset:

1. **A and B really slide; C is fixed. Each rule has a write side and a read side.**
   - **What a sliding hold stores.** Every hold of A or B stores `created_window` (the
     window of the preset at the moment of the fresh unlock, for example 15 minutes),
     `last_used`, and `stored` (its current expiry). **C** stores `t_typed` and `stored_c`.
   - **At write, for A or B** (a fresh unlock, or a valid use at time `t`): set
     `last_used = t` and `stored = t + min(created_window, new_W)`, where `new_W` is the
     current preset's window for that clock. A fresh unlock sets `created_window = new_W`. Every
     sliding write also stores `created_window = min(created_window, new_W)`, so a tighten whose
     clear was missed, followed by a loosen, can never bring the wider window back. So a sliding use can restart the clock, but never to more than the window the hold was
     created with, and never to more than the preset has now.
   - **At read, for A or B:** refuse at once when `new_W` is 0 ("not kept"). Otherwise the
     effective end is `eff = min(stored, last_used + min(created_window, new_W))`. A tightened
     preset therefore shortens a hold on the next read even if a clear was missed, and a
     loosened preset never lengthens one.
   - **For C** (fixed from `t_typed`, never slid): **at write** (the moment the password is
     typed) `stored_c = min(t_typed + C, b_expires_at)`, and on a surface that also has an app
     clock, `min(t_typed + C, b_expires_at, a_expires_at)`. This is the only place `now + C`
     is ever computed. **At read** the end is `min(stored_c, t_typed + new C, b_eff, a_eff)`,
     where `b_eff` and `a_eff` are computed as above. A and B slide, so their ends move later
     on each use; the stored C does not, so C can only get shorter, and a hold made under a
     looser preset never gets the looser window back. Refuse at once when the new C is 0.
   - **When the preset is tightened,** **every active hold on the surface is cleared at once**,
     unconditionally. The read formulas above are defence in depth for a hold that a crash or a
     missed clear left behind.
   - **Worked example** (Relaxed is 60 minutes, Balanced 15, Careful none, for clock B; times
     in minutes, the deadline is exclusive):
     - *Slide.* Balanced, fresh unlock at 0: `created_window = 15`, `last_used = 0`,
       `stored = 15`. A use at 10 sets `last_used = 10` and `stored = 25`. A read at 24 is
       allowed, a read at 25 is refused.
     - *Tighten.* Relaxed, fresh unlock at 0 (`created_window = 60`), last used at 30
       (`stored = 90`). Switching to Balanced at 31 clears the hold. Had the clear been missed,
       a read at 40 gives `eff = min(90, 30 + min(60, 15)) = 45`: allowed. A use at 40 sets
       `stored = 40 + min(60, 15) = 55`. A read at 55 is refused. Switching to Careful reads
       as `new_W = 0` and refuses at once.
     - *Loosen.* Balanced, fresh unlock at 0 (`created_window = 15`), last used at 10
       (`stored = 25`). Switching to Relaxed at 12 does not touch it. A use at 20 sets
       `stored = 20 + min(15, 60) = 35`, never 80. Only a fresh unlock after expiry (for
       example at 36, or after locking) starts a hold with `created_window = 60`.
     - *Rollback.* The same Balanced hold (`last_used = 10`, `stored = 25`). A read at 26
       is refused, and the clock then set back to 20 is still refused: the iPhone and Mac
       find `boottime >= expires_boottime`, and the extension finds
       `wall < last_seen_wall` (rules 4 and 5). Setting it back below `last_used` is
       refused too.
2. **Closing is atomic.** Locking, closing or expiring A or B on a surface
   clears C on that surface in the same step. A test locks A, then B, and
   asserts C is gone in both cases.
3. **Using a vault with a second password does not extend C.** Only typing the password starts it.
   **When C ends while A is still open** (the iPhone and Mac apps, where `C_app <= A`): the app
   closes the opened vault with a second password and zeroizes it in the same step, so the next code fill types the
   password again. The ordinary vaults stay open under A. A web tab does the same: when C ends while
   A is open, it drops the transformed key and kdf salt from page memory and keeps the vault key
   under A. In the extension, C's expiry removes only the transformed key and kdf salt (see
   "Browser extension", details, which also gives C its own cleanup alarm); the vault key stays under B.
4. **Read-time expiry with a rollback check.** Every hold stores two pairs: wall time
   `(created_wall, expires_wall)` and a sleep-inclusive monotonic time
   `(created_boottime, expires_boottime)`, plus the boot id. The monotonic clock is
   `CLOCK_BOOTTIME` where it exists and `mach_continuous_time` on Apple platforms
   (never `mach_absolute_time`, which stops while the device sleeps). **A read
   refuses the hold on any of:** a boot id that differs, `boottime < created_boottime`,
   `boottime >= expires_boottime`, `wall < created_wall`, `wall >= expires_wall`, or, for a
   sliding hold, a time before `last_used` on either clock.
   The deadline is exclusive: at the instant of expiry the hold is already gone, the same
   rule as `contracts/keywrap.md` ("At the exclusive deadline ... Denied").
   The reason for the monotonic pair: with wall time alone, a clock set back after
   a hold expired would make it valid again. Set back, the wall check passes, but the boottime is at or past `expires_boottime`, so the hold is refused. A timer or alarm
   is only cleanup, because alarms "may be delayed an arbitrary amount" (research note).
5. **A browser extension has wall time only, plus a high-water mark.** A browser cannot
   read a sleep-inclusive monotonic clock or a boot id. So every hold stores
   `created_wall` and `expires_wall`, and `storage.session` also keeps one
   `last_seen_wall`: the highest wall time the extension has seen. It is updated on every
   wake, every read and every write (the same pattern as the persisted server time
   high-water mark in `contracts/keywrap.md`). **A read refuses and clears the hold when**
   `wall < created_wall`, `wall < last_seen_wall`, `wall < last_used` or `wall >= expires_wall`. A clock set
   back after expiry is caught because the high-water mark is already past the expiry.
   **A backwards step is a reset, not a standing refusal.** `last_seen_wall` is one number for the
   whole session, so after a forward jump and its correction (a bad clock fixed by NTP) it would
   refuse every *fresh* hold until the wall clock caught up. So when any check finds
   `wall < last_seen_wall`, the extension **wipes every hold and every pending record** (intents
   and the 120 s record) in one step, and only then sets `last_seen_wall = wall`. The order is
   the safety: nothing that was made under the later clock survives the step, so setting the
   clock back can never lengthen a hold, and a hold made after the step has a consistent
   mark. The person pays one extra unlock. I rejected a `last_seen_wall` per hold: it needs the
   same wake-time update on every hold and still leaves a stuck hold after a correction. The
   remaining gap is narrow: `storage.session` is cleared by a browser restart, which ends the
   hold as well, so the mark never has to survive one. Someone who sets the clock back
   *before* the extension wakes again, with no wake in between, is the case that remains; the
   threat table says so. The iPhone and the Mac app have the full check above.
6. **There is no total ceiling** (kayg, answer 9). Nothing is "until the
   browser closes", but nothing stops a clock that someone keeps using. The longest idle gap
   is 60 minutes for the passkey and 15 for the second password in Relaxed. Because A and B slide,
   **a clock that someone keeps using stays open indefinitely**. The same holds for Balanced, and
   for Careful's clock A in the app. The threat table says so.
7. **On the iPhone, the app's holds and AutoFill's holds are separate.**
   - **C_app** lives in the app's memory beside A, and `C_app <= A`.
   - **The saved unlock** lives in the keychain, for AutoFill, in Relaxed and Balanced only. It is
     one item per vault that AutoFill has opened. It holds that vault's vault key, and for a vault
     with a second password also the transformed key and kdf salt, which is **C_autofill**. It
     reads with no Face ID (see "iPhone AutoFill"). Its sliding clock is B, written by rule 1, and
     C_autofill is a fixed clock from the typed password that ends under B. **Careful keeps no saved
     unlock**: every fill asks for Face ID.
   - They do not share an expiry.
   - **Tightening the preset in the app deletes every saved unlock at once**, unconditionally, and
     the new preset is stored where AutoFill can read it. As defence in depth, an item that was
     missed is checked at read time against rule 1's formulas for the current preset and refused
     when its window is 0.
   - **The accepted limit, said plainly:** nothing can delete a keychain item when the screen
     locks, and AutoFill reads the saved unlock with no Face ID. So until it expires, or until the
     preset is tightened, anyone who has the phone unlocked can fill from it. kayg accepts that
     (answer 1). Careful is the preset that does not have it.
   - **When iOS ends the app**, its memory (A and C_app) is gone, which is a lock. The
     keychain item stays: nothing runs to delete it. It is never read once expired and is
     checked by the full rollback test in rule 4. Opening the app again deletes any item that
     is already expired.

kayg kept these numbers and set no total ceiling (answer 9). They are still tuned against real
use once the figures exist.

## Two kinds of unlock

Round one used "a passkey tap" for three different jobs. They are different
mechanisms and the design now names them.

| | What it is | Where it works | What it gives |
|---|---|---|---|
| **Passkey** (WebAuthn, with the PRF extension) | The account's passkey, the first factor (D24). | A tab of the web app, the Mac and iPhone apps, and **the extension's own page or window** (see below). | The account key. The vault wraps open under it and give each vault's key. |
| **Device key with Face ID or Touch ID** | A random 256-bit symmetric key in a keychain item with `SecAccessControl` (`biometryCurrentSet`), so each use needs the biometric. The account key is sealed under it as a `DeviceLocalSeal` (`unlock.rs`). **What is missing is the Apple Keychain wiring** (creating the item with the storage bounds below and calling the seal and unseal functions that already exist in `unlock.rs`); it needs no server part and no U16. | iPhone and Mac apps and their AutoFill extensions. | The same account key, unsealed on the device on each fill in Careful, and on the first fill of a hold in Relaxed and Balanced. The seal never leaves the device. |

Why two: the OS passkey sheet cannot be run from iOS AutoFill for a self-hosted
domain. The device key needs no sheet. It is not a second secret: it proves that
the person is present at an enrolled device.

**The device key never produces a server-stored wrap (D434).** Two ways to use a device key
were weighed. (1) A server-stored wrap of `AccountDek` under a device key (a Secure Enclave
P-256 key, or a D151 browser or extension key) is classical only: a harvest-now-decrypt-later
attacker who keeps the server's ciphertext could later open every vault. Making it safe would
need a hybrid wrap (P-256 plus ML-KEM-1024, with the decapsulation key in the gated keychain
or a local store), which is more code on the path of every unlock and adds a second device
secret to protect. (2) **A device-local seal** keeps the wrap on the device: a random 256-bit
symmetric key seals the account key with the `DeviceLocalSeal` of `unlock.rs`, and neither the
seal nor the key leaves the device. **Chosen: (2).**

**Where the key and the seal live, so "never leaves the device" holds against backups.**

- **The device key** is a keychain item with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`,
  `kSecAttrSynchronizable = false` and `SecAccessControl` `biometryCurrentSet`. `ThisDeviceOnly`
  keeps it out of iCloud Keychain and out of backups that restore to another device.
- **The seal blob** is a `ThisDeviceOnly` keychain item too, or a file that has
  `isExcludedFromBackup = true`. A plain file in an App Group container would go into iCloud
  and iTunes backups by default, which would break the claim. The build job picks one of the
  two and a test reads the attribute back; it never uses a plain file.
- **The Mac** follows the same rule: the key is a `ThisDeviceOnly` item that is not
  synchronizable, and the seal is a `ThisDeviceOnly` keychain item or a file excluded from
  Time Machine and iCloud backup. Both keychain items set `kSecUseDataProtectionKeychain = true`:
  without it macOS uses the older file-based login keychain, which ignores `ThisDeviceOnly` and
  `biometryCurrentSet` and is copied by Time Machine.
- **With no device passcode the key cannot exist.** The item class cannot be created, so there
  is no `DeviceLocalSeal` and no Face ID or Touch ID unlock on that device. Careful's AutoFill
  unlock ends with it, and so does the saved unlock of Relaxed and Balanced: the app still unlocks with the passkey
  sheet, and AutoFill offers "Open infraternal" (see "iPhone AutoFill", "No passcode").

The owner rule is that keys are hybrid
or post-quantum wherever possible, never classical; (2) has no classical public-key step at
all. **What does and does not touch the server.** Only the `DeviceLocalSeal`, and any
device-key wrap, never touches the server. The passkey's own `AccountKeyWrap`
(`{salt, nonce, ciphertext}`, HKDF info and AAD `infraternal/keywrap/v1|<user_id>|passkey`,
`contracts/keywrap.md` lines 38 to 58) is stored on the server, returned by the `wraps` action
(`[{kind, key_id, wrap}]`, line 98) beside the user id, credential id and PRF input version.
The PRF output is the input key material that opens it, so the wrap is HKDF-SHA256 plus
AES-256-GCM under a 256-bit symmetric secret with no classical public-key step, and D434 is
satisfied. Each vault's `VaultKeyWrap` is fetched per vault. The server sees only ciphertext
in both cases.

**A silent browser key is not a confirmation.** In a browser the same shape is a
non-extractable WebCrypto AES-256-GCM key in the browser's own store. It unseals with **no
prompt of any kind**: any code that runs in that page can use it. So it proves no person is
present and **cannot serve as Careful or as a loosening confirmation.** It may back only the
Relaxed and Balanced holds, where nothing is asked anyway. A person's presence in a browser comes
from the passkey, run by the extension's own window or by a tab.

**What is post-quantum and what is not (D434).** The WebAuthn signature that proves the
passkey tap is classical, and a browser cannot change that. Nothing it signs is a secret
that decrypts a vault. The key path itself is symmetric: the passkey's PRF output goes through
HKDF-SHA256 and unwraps with AES-256-GCM, all 256-bit symmetric, which a quantum computer
only weakens to about 128 bits. The server sees ciphertext only. So no preset adds a classical
key agreement to the vault key chain.

**The extension's own window can run the passkey.** Since Chrome 122 and Firefox 150, an
extension page may call `navigator.credentials.get()` with `rpId` set to a domain that the
extension's host permissions cover. The `clientDataJSON` origin is then the extension's own
(`chrome-extension://<id>`, or Firefox's `moz-extension://<uuid>`, which is random per
installation and stable only within one Firefox profile, even with a fixed gecko id). The PRF
output does not depend on the origin, so the same passkey gives the same account key as in the app.
Nothing the server serves runs in that window, which is what D491 asks for. It needs no tab
and no U22. (Sources: MDN, "Use Web Authn API in web extensions"; Firefox bug 1956484.)

What this does not give, said plainly:

- **A service worker cannot show the prompt.** The ceremony has to run in an extension page
  or window, so the worker opens one and waits.
- **In Firefox a pop-up closes when the prompt opens** (bug 2026687), so there the extension
  uses its own tab or window and never a toolbar pop-up.
- **Our host permission for the server's origin is optional and granted at run time.** Nobody
  has tested whether a run-time grant counts as "covered by the host permissions". That is a
  build-job measurement ("What a build job measures"), not a fact. If it does not count, the
  build job stops and brings the choice back to kayg; it does not pick a fallback itself.
- **A PRF unlock needs no server check**: the browser asks the passkey, and the PRF value opens
  the wraps on the device. How a loosening tap is checked, and how the extension fetches its
  wraps, follow the extension-auth design (#801), decided by kayg on 2026-12-11 (see "Binding the loosening confirmation").

### Invariants for the extension's passkey window

The window handles the PRF output and the account key, so these hold, and each has a build-job
test (see "What a build job measures before it ships").

**Triggers.**

- The unlock and confirm page is **not** in `web_accessible_resources`, and the manifest has no
  `externally_connectable` and no `onMessageExternal` handler. A web page or another extension
  cannot open it or message it.
- Only a browser-trusted extension gesture creates a pending intent: the toolbar action, a
  context menu entry, a keyboard command, or the extension's own settings page. A content script
  or a web tab never does.
- The window loads its intent by an opaque, single-use `request_id` kept **in `storage.session`,
  never in worker memory** (except in the Firefox fallback of "Where the held key lives", where
  nothing is stored and a tab-bound handoff is pulled once instead): an MV3 worker dies after about 30 seconds idle while the passkey
  window is still open. **A pending intent has a bounded life**: it carries `created_wall` and
  `expires_wall` (60 seconds after creation, an exclusive deadline), is refused and deleted when
  `wall < created_wall`, `wall < last_seen_wall` or `wall >= expires_wall`, and a one-shot
  (`when`) alarm at its deadline removes it, so an abandoned click cannot be redeemed later. It is never read from URL parameters. `storage.session` gets
  `setAccessLevel({accessLevel:"TRUSTED_CONTEXTS"})` on top-level worker init and again before
  each write, not only in `onStartup`, because a revived worker does not run `onStartup`. It shows the exact origin being filled (scheme, host name and port), or the
  from-to change (a preset change, or one vault's "Ask every time" switch going on to off), and calls `navigator.credentials.get()` only after an explicit click
  inside the window.
- `rpId` comes only from the server configuration pinned in the extension's own IndexedDB, with
  `userVerification: "required"`. Nothing from the intent, a page or the server's reply can
  change it.

- **The fill goes only to the exact origin and frame the intent named.** At gesture time the
  intent records:
  - `tabId`;
  - `frameId`: 0 for the toolbar action or a keyboard command, the menu's own `info.frameId` for a
    context menu;
  - for a subframe on Chrome, the frame's `documentId`, taken from the browser and never from the
    page or the menu data (neither `contextMenus.OnClickData` nor `tabs.Tab` carries one). Before
    the intent is written, the worker binds it:
    1. It injects the content script into that one frame only (`scripting.executeScript` with
       `{tabId, frameIds: [frameId]}`), since nothing runs on page load, and keeps the
       `documentId` the injection result reports. If the extension may not inject there, the
       binding fails. **The extension holds `activeTab` only, which covers the tab's top-level
       origin, so in practice only an iframe of that same origin can be bound.** An iframe from
       another origin (an embedded sign-in frame, say) fails here and is not filled; the person
       copies the value from Secrets. The build job measures this in current Chrome before the
       text promises more (see "What a build job measures").
    2. It pings that frame (`tabs.sendMessage` with `frameId`) with a fresh random nonce, kept in
       the worker's memory for this one wait.
    3. The content script answers with `runtime.sendMessage` carrying the nonce. The worker takes
       the first answer whose browser-set fields all match: `sender.id` is this extension,
       `sender.tab.id` and `sender.frameId` are the intent's, `sender.origin` is a string, is not
       `"null"` and equals the frame's origin, and `sender.documentId` is not empty and equals the
       `documentId` the injection reported. It records that
       `documentId` and deletes the nonce at once, so a second answer with the same nonce, from
       any document, finds nothing.
    4. The wait is bounded (500 ms; a local message takes a few milliseconds). The nonce is deleted
       when the wait ends, and a worker that dies during it takes the nonce with it.

    Only then is the intent written, with its `documentId` already in it, and the unlock window
    opened or the held fill sent. So the intent stays immutable and single-use, the window reads
    the `documentId` in its one read, and no passkey is asked for a frame that cannot be bound.
    No answer in time, a mismatch, or a sender without `documentId` means **no subframe fill**
    for this gesture (fail closed; the person copies the value from Secrets). One gap stays, said
    plainly: if the frame navigates to another document **of the same origin** between the click
    and the ping, the new document is the one bound. It cannot be closed without a `documentId`
    in the click data, and it stays within the origin the menu showed. Frame 0 needs no ping. On Firefox 153 and later (the extension's minimum) the same ping applies;
  - for a subframe, also the **top-level origin** (`topOrigin`), from the tab's URL at gesture time,
    never `"null"`; an opaque top level (`data:`, `about:blank`) binds nothing;
  - the full **origin** (scheme, host name and port, never `"null"`), not only the host. It is
    taken from **the frame the gesture was in**: the tab's URL for frame 0, and the menu's own
    `info.frameUrl` for a context menu in a subframe, never the top-level tab URL.

  So a downgrade from `https://app.example` to `http://app.example`, or a move to another port on
  the same name, does not match.

  Whichever context sends the fill (the worker, or the window under Careful) checks the target
  right before sending, in this order:
  1. It re-reads the tab with `tabs.get(intent.tabId)`. Reading the recorded tab is allowed;
     `tabs.query` stays banned.
  2. It aborts if the tab's URL, or a `pendingUrl` mid-navigation, has a different origin from
     the one recorded for the top level: `intent.origin` for frame 0, `topOrigin` for a subframe.
     So a subframe is compared with its own origin, and a top-level navigation still aborts it. For a subframe (`frameId !== 0`) the top-level URL says nothing
     about whether that frame navigated, so the target is bound to the frame's **document**:
     - On Chrome, `documentId` names one document, and a navigated frame has a new one. So
       `tabs.sendMessage` with the recorded `documentId` cannot reach whatever loaded after. A
       subframe intent with no recorded `documentId` sends nothing; it never falls back to
       `frameId` alone, which would reach whatever document the frame holds by then.
       Same-document navigation (`history.pushState`, a hash change) keeps the `documentId` and
       cannot change the origin.
     - **Firefox 153 and later (the extension's minimum, kayg, answer 17).** Firefox 153 added
       `documentId` (Firefox bug 1891478; MDN, "Firefox 153 for developers" and "Work with
       documentId"). Firefox binds a subframe exactly as Chrome does above: the injection's
       `documentId`, the ping, and `tabs.sendMessage` with `documentId`. It asks for no
       `webNavigation` permission and shows no install warning. Same-document navigation keeps the
       `documentId`; a navigated frame has a new one. **If the build measurement ("Measure in the
       build", item 2) shows that Firefox 153 does not deliver this, the build job stops and brings
       it back to kayg.** There is no address-based fallback.
  3. It sends only to that one frame: `tabs.sendMessage` with `frameId`, and for a subframe on
     Chrome with its `documentId` too (the browser then requires both to name the same frame). Firefox 153
     and later passes `documentId` too, so the same pair is sent there; whether Firefox enforces
     `{frameId, documentId}` together is a build test (see "Measure in the build"). It never broadcasts to every frame of the tab, so an embedded third-party frame gets
     nothing.

  The message carries the expected origin. The content script checks
  `location.origin === expectedOrigin` (and not `"null"`) **synchronously, before it touches the
  page**, so a navigation that commits between the worker's check and delivery still receives
  nothing. Any mismatch aborts, and nothing is sent or written.

**Secret lifetime.**

- The PRF output and the `AccountDek` live only in the window's memory, for the single unwrap of
  the requested vault's key. A loosening tap asks for no PRF at all, so it loads neither. They never go into any `storage.*`, any message to a worker, content
  script, tab or other extension, or any server request. The `prf` property is stripped from the
  client extension outputs before anything leaves the window (`contracts/keywrap.md` line 60).
- The window writes only the per-vault hold (Relaxed and Balanced) to `storage.session` with
  `TRUSTED_CONTEXTS`, next to the non-secret `last_seen_wall` and the pending records. Under
  **Careful** it writes no vault key anywhere: it opens the KDBX, sends only the one matched login
  or code to the fill, zeroes its buffers and closes.
- **The window does the unwrap; the worker does not.** If a build found that the worker had to,
  the doc would have to say what crosses the message and for how long. **The window writes no
  Secrets key to `storage.local` or to its IndexedDB** (the extension holds no Secrets key there at all), and
  the spy test allows none there. The bearer API key, the profile key and the
  pinned keys of the sign-in design live in the extension-origin IndexedDB (#801 Appendix C); they are not Secrets keys. As written, only the
  vault key (or, for a vault with a second password, the vault key, transformed key and kdf salt) goes to
  `storage.session`, and only when the preset keeps a hold.

**Binding the loosening confirmation.**

This follows the extension-auth design (#801), decided by kayg on 2026-12-11. What presets **requires** from it, and how that design meets each
requirement:

- **the tap is a signature, checked on the device, over a single-use challenge that names the
  from-to change.** It is one `navigator.credentials.get()` without `prf`. The challenge is the
  unpadded base64url of a domain-separated digest over the change **and a fresh 256-bit random
  nonce drawn for this one record**, so two loosenings of the same change never share a
  challenge, and an old assertion (a synced passkey's signature count stays 0) matches nothing.
  It expires after 120 seconds, the same life as the record below, and is consumed as that
  record is.
- **the signature is checked against the account's enrolled passkey, through a key path a hostile
  server cannot swap**, so a server that returns its own key cannot make its own tap count. The
  key is the public key (SPKI) from a complete pinned list sealed under `AccountDek`: each entry
  is `(credential_id, SPKI, rp_id)`, so two RP IDs can coexist during a server move. The
  extension keeps a floor of `(generation, digest)` and refuses a lower generation, and an equal
  generation with a different digest. A pairing note sealed by the approving device is
  checked at the extension's first PRF unlock; it carries the pinned-key floor and **no preset
  content** (D503). A passkey that is not yet pinned proves itself once, by signing a fresh local
  challenge. **A loosening is refused until that first unlock has pinned the keys, and for good if
  the note is missing or fails its check** (wrong nonce, AAD or digest); the extension then has to
  pair again. **No vault opens either** until the note has verified and its `vault_floors` are
  committed, so a dropped or corrupted note cannot skip the vault floors. That gate protects the key pinning of the sign-in design, not any preset: a preset
  never depends on the note. The verifier rules are the design's Appendix A,
  in full. In short: ES256 or RS256, strict signature decoding, `type` `webauthn.get`, the
  extension's own origin, `crossOrigin` not true and no `topOrigin`, `rawId` equal to a pinned
  entry and `rpIdHash` equal to the hash of **that entry's** `rp_id`, UP and UV set and AT unset,
  and a signature count where 0 then 0 is allowed and anything else must rise.
- **user verification is required** and checked: the UV flag must be set, so a touch without a
  PIN or biometric does not loosen anything.
- it loads no PRF output and no `AccountDek`. The tap is a classical passkey signature, because
  authenticators offer nothing else today. It is a proof that a person is present, not our
  encryption, so it carries no "not post-quantum" note (kayg, 2026-12-11).

What presets itself owns, as storage and clock rules for the 120 second record:

- the record lives in `storage.session` (in the Firefox fallback, in the window's memory instead;
  see "Where the held key lives") and carries `created_wall` and `expires_wall`
  (`created_wall + 120 s`), and the deadline is **exclusive**: at `expires_wall` it is already gone;
- a read refuses the record on the clock-rule-5 checks that apply to it: `wall < created_wall`,
  `wall < last_seen_wall` or `wall >= expires_wall`, and then deletes it;
- it is **consumed on the first attempt, pass or fail**: the verifier takes the record and
  deletes it before the signature check starts, and checks run one at a time, so two checks
  racing for one record find it once. A failed tap needs a new record and a replay finds nothing;
- it creates no hold and extends none.

### What another extension can do

A browser gives the same power to every installed extension with host permission for the
server's address (for example `<all_urls>`): it can also call `navigator.credentials.get()` with
that `rpId`. The operating system's prompt still appears, but its text and the page behind it
are not under our control and can be made to look like ours. If the person approves, that
extension gets the **PRF output**, and with it the account key, for every vault of the account.
We cannot stop this from inside our extension; no manifest field of ours limits another
extension's permissions. **kayg accepts this risk (answer 3), as an owner-visible line**
(the threat table says so). Nothing on our side reduces it: PRF ignores the
origin, `allowCredentials` does not help, and a per-extension salt does not help while
`AccountKeyWrap` uses the public v3 PRF input (`contracts/keywrap.md` line 303). A prompt that
appears without our window open is a sign the person can learn to notice, and the copy in the
store listing can say so.

**The capability exists whatever we build.** The platform lets any extension with that
host permission ask for the passkey, with or without our window. Using our own window adds
only a habit: people get used to OS passkey prompts that appear outside a browser tab. To use the
PRF output the other extension also needs the account's `AccountKeyWrap`, which it gets through the
same host permission on the web tab's own requests, or from a compromised server.

**Careful, per surface:**

| Surface | What "every fill" asks for |
|---|---|
| Web | A passkey tap in the tab, when the tab is locked (clock A is 2 minutes). |
| Extension | **A passkey tap in the extension's own window (kayg, answer 3).** The window opens for each fill, asks the passkey with PRF, opens the vault and closes. It runs no server-served code and needs no tab. Until the run-time host permission is measured this is the design; if the measurement fails, the build job stops and asks kayg, and does not fall back to a tab or to a silent key. A silent WebCrypto device key is not an option for Careful (see above). The extension never loosens a preset on a message from the tab. |
| iPhone | **Careful:** Face ID on the device key, on every fill. Relaxed and Balanced ask for Face ID on the first fill only; the saved unlock then fills with no Face ID until it expires (see "iPhone AutoFill"). No passkey sheet. |
| Mac | Touch ID on the device key, on every fill (AutoFill asks the open Secrets app, which asks every time in Careful). Auto-type is separate work with its own design (#888); this table only fixes how it asks. |

The second password is typed on top, in every preset where C is not held. A
password is typed into a page of the extension or into the app: that is not a
passkey ceremony, so an extension page can host it, in the same window.

## What is held

"Held" is a short-lived unlock that lets the next fill skip a prompt. Round one
said it held "the derived key" and so skipped the slow password check. That was
wrong. The real chain, from `unlock.rs` and `contracts/keywrap.md`, is:

1. A **passkey** (its PRF output) or a **device key** unwraps the **account key**
   (`AccountDek`).
2. Under the account key, each vault has a **vault key wrap** (`VaultKeyWrap`).
   Unwrapping it gives that vault's random 256-bit **vault key** (`VaultKey`).
3. The vault key opens the **outer envelope** of the vault (`VaultEnvelope`,
   AES-256-GCM). Inside is the KDBX file, which `kdbx.rs` opens through
   keepass-rs, always running the key derivation (Argon2id).
4. A vault with its own password also needs that password's component to open the
   inner KDBX.

So the vault wraps do **not** sit under the passkey or the device key directly:
they sit under the account key. There are five different things a surface could
keep:

| What is held | What it saves | What it does not save |
|---|---|---|
| The **account key** | The passkey tap or the biometric, for every vault. | Everything after it. It is the widest hold: it opens every vault of the account, so it is **not proposed**. |
| One vault's **vault key** (from its vault wrap) | The passkey tap or the biometric for that vault. | The Argon2id run. 1 MiB, 1.4 ms in a browser engine's Argon2id alone. |
| For a vault with a second password, the triple **(vault key, transformed key, kdf salt)** (kayg, answer 4) | The passkey tap, the biometric, retyping the password **and** the Argon2id run (19 MiB, 2 passes; see the comparison below). The vault key opens the outer envelope; the transformed key is the Argon2id output for this file's `kdf_salt`. **The raw password and any password hash are never held.** | Nothing about a later save: a save draws a new salt and seed, so the held transformed key stops working. A fill only reads, so that is rare, and the hold is then refused and the password asked again. |
| For a vault with a second password, the pair **(vault key, composite key)** (rejected) | Same, but the Argon2id run still happens on every open. | Not proposed: under KDBX 4.1 the password component is the unsalted SHA-256 of the password and the composite key is one more SHA-256 of it, so a thief who gets the held value can try guesses at two SHA-256 per guess, skipping Argon2id entirely. |
| The opened vault in memory | Everything. | Only the Mac app and the web tab can do this; an extension or AutoFill process that exits cannot. |

**The two options weighed for the hold of a vault with a second password, with honest costs.**

| | (vault key, composite key) | (vault key, transformed key, kdf salt) |
|---|---|---|
| Work at each held fill | The whole open again: 24.0 ms native (an M1 test process), Argon2id alone 26.5 ms in Safari's wasm. | No Argon2id. AES-GCM, gzip and XML only. **Not yet measured**, so no figure is claimed. |
| Peak memory | 26.8 MiB for the whole native test process, against about 120 MB per iPhone AutoFill process (Argon2 at most 32 MB). | Without the 19 MiB Argon2 block, so lower. **To be measured on a real iPhone.** |
| If the held value is stolen | A fast offline attack on the password: two SHA-256 per guess, no Argon2id. The password may be reused elsewhere. | The vault file this salt belongs to opens for as long as the file is not re-saved. The password cannot be tried against it at a cheaper price than Argon2id, because the held value is already past that step. |
| What invalidates it | Nothing but the password changing. | **A save during the hold** (new `kdf_salt` and seed). The hold is refused when the file's salt differs from the held one, and the password is asked again. Fills only read, so that is rare. |

**Decided: (vault key, transformed key, kdf salt)** (kayg, answer 4: "Stretched key, not password"). It never lets a stolen hold become a
password guess at SHA-256 speed, it removes the Argon2id cost and memory from each held fill,
and its one weakness (a save) is rare and fails closed.

**An API addition for this hold.** `DatabaseKey` in our pinned
`kaygdotorg/keepass-rs` fork (the KeePass library we pin and maintain ourselves) takes a password string and derives
everything from it. A hold keeps the transformed key, so the fork needs one small addition: a
way to build `DatabaseKey` from an already-derived transformed key together with the
`kdf_salt` it was derived for, and to refuse a file whose header salt differs. It does not
change the file format. kayg took it (answer 4).


What a held fill still costs depends on the kind of vault:

- **An ordinary vault** still runs its own open: its 1 MiB Argon2id, AES-GCM, gzip and XML.
  Relaxed and Balanced remove the prompt, not that work.
- **A vault with a second password, with a hold,** skips the 19 MiB Argon2id, because the hold already keeps its
  result. It still runs AES-GCM, gzip and XML. That figure is **not measured**.

### Where the held key lives

| Surface | What is held | Where | Not written to |
|---|---|---|---|
| Web tab | The vault key of each opened vault; for a vault with a second password, (vault key, transformed key, kdf salt). | Page memory. | Any storage. A reload locks it. |
| Extension | The same, per opened vault, with `created_window`, `last_used`, `created_wall`, `expires_wall` and one `last_seen_wall` (clock rules 1 and 5), plus the pending intents and the 120 s loosening record (no secret in them). | `storage.session` with `setAccessLevel({accessLevel:"TRUSTED_CONTEXTS"})`, set on worker init and before writes. | `storage.local`, `storage.sync`, and never to a content script. |
| iPhone app | The opened vault (C_app: nothing more; the open vault already holds what the password gave). | App memory, mlocked where the OS allows, zeroized on lock. | Disk. |
| iPhone AutoFill | **Relaxed and Balanced, the saved unlock:** per opened vault, its vault key; for a vault with a second password also (transformed key, kdf salt) for C_autofill; with `created_window`, `last_used`, the two time pairs and the boot id (`kern.bootsessionuuid`). **Careful: nothing.** | A keychain item of class `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` in a shared `kSecAttrAccessGroup`, never synced, with **no biometry or passcode prompt on read** (see "iPhone AutoFill"). | Anywhere else. |
| Mac app | The opened vault. | App memory: mlocked, zeroized on lock, crash dumps off (D432). | Disk. |
| Mac AutoFill | Nothing of its own (see "The Mac"). | None. | None. |

**An invariant with a test:** the extension sets the access level to
`TRUSTED_CONTEXTS` on top-level worker init and before each write, and a browser test fails if a content script can
read `storage.session`. Without it, a compromised page's content script could.
**Firefox:** feature-detect `storage.session.setAccessLevel` before calling it. The
content-script read test runs on Firefox too and is the real guard; where the call is missing
and the test cannot show that content scripts are refused, the extension holds nothing there
and behaves as Careful. The pending intents and the 120 s record are kept in `storage.session` only
where a test shows that a content script can neither read nor write it (a write could plant an
intent or a loosening record, not only leak one); the build fails if they are written there without
that proof. Where it cannot be shown, nothing goes through storage or the URL. The worker captures
the intent **at gesture time**: `{fill, tabId, frameId, origin, documentId, topOrigin}` (the last two for a subframe, as the subframe rules require) or `{loosen, kind, vault_id, from, to}`, where `kind` is `preset` or `vault_ask_every_time` and `vault_id` is set only for the second. It keeps that as a
single-use handoff in its own memory, **bound to the one unlock tab it opens**. The worker creates
that tab blank, records `unlockTabId -> {intent, created_wall, expires_wall}` (a 60 second
exclusive deadline), and only then navigates the tab to the unlock page with `tabs.update`. That
way no message can arrive before the binding exists. The window pulls the handoff once with
`runtime.sendMessage`, and the worker deletes it as it answers. The worker answers only a sender
that meets all of these:
- `sender.id === runtime.id`;
- `sender.tab.id === unlockTabId`;
- `sender.frameId === 0`;
- `sender.url` exactly `runtime.getURL(<unlock page>)`.

A content script, another extension page, or an older unlock window reloaded after a new gesture
gets nothing. Two quick gestures open two tabs with two bindings and cannot cross. The binding is
cleared on `tabs.onRemoved` and at its deadline. The window keeps the intent and the 120 s record in its own memory, checked
with wall time and `performance.now()`. A reload of the window, or a session restore, finds no
handoff and fails closed. The window never queries tabs by itself, so a page that steals focus
cannot change what it fills. If the worker dies before the window pulls the handoff, that one
request is lost and the person repeats the gesture. The manifest asks for the `storage`, `unlimitedStorage`, `alarms` and `idle`
permissions, and the permission list in the store text says what each is for (`alarms` for
the expiry cleanup, `idle` for the OS screen-lock clear). **The Firefox manifest asks for no
`webNavigation` and shows no such warning**, because Firefox 153 or newer binds a frame by
`documentId` as Chrome does (kayg, answer 17). Neither manifest asks for `webNavigation`.

**What this does not protect against, said plainly:**

- A person at an unlocked browser can open the extension's DevTools and read
  `storage.session`. A held key is readable to anyone at the keyboard. The clock
  limits how long; it does not hide the key.
- The store is not memory-locked. A held key can reach swap, a hibernation
  image or a crash dump. The Mac app locks its memory; the browser does not.

### Where the encrypted data and the floor live

The earlier browser-fill design said the extension "holds no vault": the open, unlocked
infraternal tab held the vaults and released one item per request, with no bulk export.
**This design amends that rule** (kayg, answer 2: the extension is its own peer and opens vaults
by itself). To open a vault with no tab the extension needs three things it never had under that
design:

1. **The encrypted vault bytes.** Fetched from the server for each open (the
   server only ever sees ciphertext), or cached as ciphertext in the extension's own IndexedDB.
2. **The wraps.** Two kinds, both ciphertext. First the passkey's `AccountKeyWrap`
   (with the user id, credential id and PRF input version): the PRF output from the extension's
   own window is the key material that opens it and gives the account key. The extension
   fetches it over the extension route of the extension-auth design (#801): a scoped token plus
   a per-request proof, never the cookie route `/auth/wraps`. It may cache it as ciphertext in
   the extension's own IndexedDB (it is not a secret without the PRF output). Then each vault's `VaultKeyWrap`, fetched per vault; the account
   key opens it and gives that vault's key. **Only the `DeviceLocalSeal`, and any device-key
   wrap, never touches the server**; on a device with a device key the account key comes from
   that seal instead, and the seal is never fetched.

   **The standalone extension authenticates those fetches as the extension-auth design (#801), decided by kayg on 2026-12-11 says**: a
   scoped bearer token plus a per-request proof from its profile key (the server keeps profile
   keys in its database for this), on a route that refuses cookies and sends no CORS headers.
   It re-pairs at the token's hard end (D337 unchanged; the approved lifetime is longer). Today
   the cookie routes refuse an extension's origin (`contracts/keywrap.md` lines 76 to 80), so the standalone extension
   cannot ship before that route does.
3. **The version floor** (`min_generation`: the lowest vault version this device will accept; D491, U18). Without it a hostile server can
   serve an older vault, so the extension must keep its own floor per vault,
   in the extension's own IndexedDB (it is not a secret). It must refuse a vault below the floor.
   **The floor is raised only after the envelope verifies.** `verify_and_open_vault_envelope`
   (`envelope.rs`) checks the structure, `vault_id`, `generation >= min_generation`, the
   `account_key_binding` and then the AES-256-GCM tag with the generation in its AAD. Only when
   it returns success does the extension set `min_generation = max(min_generation, generation)`.
   The number is never read from an unauthenticated header: a hostile server could send a forged
   high `generation` and, if that raised the floor, every real vault would then be refused (a
   permanent denial of service for that vault on that device). A first open, a missing entry, the
   approver's `vault_floors` after a pairing or a recovery re-pair, and partial loss follow "Rules
   for the extension's storage"; a floor seeded or kept there is never lowered.

**The amended rule.** The extension holds the vault engine (the KeePass file format plus Argon2id,
as WebAssembly), the encrypted vaults, the wraps and its own version floors. It opens vaults itself
and fills with no infraternal tab open. The earlier lines "holds no vault" and "no bulk export" now
read: it may hold the vaults it is currently allowed to hold, for as long as clock B says, and it
never lists them or exports them in bulk. Each fill still releases one matched item.

**Why not ask the tab.** Asking the tab would run every unlock inside server-served JavaScript, which
is exposed to a hostile server until U22 (the extension's check of the served bundle) ships. The
extension's own window runs the passkey and no server-served JavaScript, so this does not wait for U22
and needs no U16. What it costs: the trust change (a compromised extension exposes more: the
encrypted vaults, the wraps and held keys), the authenticated fetch path (the extension-auth design,
#801), and the run-time host permission measurement. Where the rest of this document says "extension",
it means this standalone extension.

## What each preset does on each surface

### The Secrets app (web, iPhone, Mac)

| | Relaxed | Balanced | Careful |
|---|---|---|---|
| Web | Passkey tap on opening. Locks after 60 minutes without use. A reload or closed tab locks it. | Same, 15 minutes. | Same, 2 minutes. |
| iPhone | Face ID on opening. Locks 60 minutes after you leave the app. | 15 minutes after you leave the app. | Locks when you leave the app. |
| Mac | Passkey or Touch ID on opening. Locks after 60 minutes without use. | 15 minutes. | 2 minutes. |

### The Mac

The main app runs in **one long-lived process** that holds the opened vault in locked memory
(D432): `mlock`, zeroize on lock, crash dumps off, and listeners for sleep, screen lock and fast
user switch that clear everything.

**macOS AutoFill is a separate extension process** that exits between fills. It cannot hold
anything, so **it asks the open Secrets app** (kayg, answer 6: "agreed, since our entire app is
deep-linkable this should be easy to do"). The item crosses the XPC connection. **While Secrets is
unlocked under Relaxed or Balanced, the app serves the fill with no new prompt** (the app's own
unlock is the one that counted). **When Secrets is locked, the app asks for Touch ID first, and in
Careful it asks for Touch ID on every fill.** If the app is not running, the extension says so and
offers to open it. There is no keychain hold on the Mac: the memory stays in the one process that
locks it. I rejected a separate saved unlock for the helper, because the key would then live outside
the app's locked memory and nothing deletes it on lock.

**Auto-type is separate work** (#888): a global shortcut that types into the focused window. It is
new work with its own design. Presets only fix how it asks: its prompt names the target ("Type your
password into Safari for github.com") in every preset, and in **Careful** it asks for Touch ID on
every type.

### Browser extension (Chrome, Firefox)

The extension opens vaults by itself (see "Where the encrypted data and the floor live"), so these
rows apply:

| | Relaxed | Balanced | Careful |
|---|---|---|---|
| What the extension keeps | The vault key of each opened vault, in `storage.session` with an expiry time. | Same. | Nothing. Each fill opens the extension's own window for the passkey (kayg, answer 3) and the key is forgotten after the fill. |
| Ordinary vault | One passkey unlock in the extension's own window, then fills with no prompt while used within 60 minutes. | 15 minutes. | An unlock for every fill. |
| Vault with a second password | **(vault key, transformed key, kdf salt)** is kept: the password once, then the menu only and no password for 15 minutes after typing it. | 5 minutes after typing it. | The password for every fill. |

The extension's own window runs the passkey itself (see "Two kinds of unlock"). The first
unlock of a vault is that passkey tap, with PRF, in an extension page or window: a worker
cannot show the prompt, and in Firefox a pop-up closes when it opens, so Firefox uses the
extension's own tab or window. Nothing the server serves runs there. Whether the optional
host permission, granted at run time, lets that page ask for the server's passkey is not
measured yet; if it does not, the build job stops and brings the choice back to kayg.

Details:

- **Expiry is checked at read time.** An alarm is cleanup. Alarms are one-shot
  (`when`), never `periodInMinutes`, because a repeating alarm wakes the worker
  for nothing.
- **A sliding hold is a write on every fill.** Each fill does one
  `storage.session` write and reschedules one alarm, for the vault key's sliding clock B. A fixed C
  adds no write and no alarm reschedule of its own: using a vault with a second password never touches
  `t_typed` or `stored_c`. **What C's expiry removes:** only the password-derived part, the
  transformed key and the kdf salt (with `t_typed` and `stored_c`). The vault key stays, under B,
  so the next fill needs the second password again but not a new passkey tap. Ending B (or A) removes
  the whole hold, vault key included, in the same step (clock rule 2). The expiry is a read-time refusal and the removal
  happens at that read. **C gets its own one-shot cleanup alarm**, set once at `stored_c` when the
  password is typed and never rescheduled by a fill, so an idle hold of a vault with a second password does not leave the
  transformed key readable in `storage.session` after C has ended while B still runs. Like every
  alarm it is cleanup only; the read-time refusal is the guard.
  **A hold records the window it was created with.** A sliding fill extends the hold
  only to `last_used + min(created_window, new window)` (clock rule 1), never to a looser
  preset's window; a looser preset
  applies only when a fresh unlock makes a new hold.
- **Wall time plus a high-water mark.** The extension cannot read a boot id or a
  sleep-inclusive clock (clock rule 5), so its rollback check is wall time against
  `created_wall`, `last_used`, the stored `last_seen_wall` and `expires_wall`, with
  `last_seen_wall` updated on every wake, read and write. A read where `wall < last_used` is
  refused, like the other three. `wall < last_seen_wall` wipes every hold and pending record and
  then resets the mark to `wall` (clock rule 5), so a clock corrected after a forward jump costs
  one unlock and does not block later ones. A sliding hold also stores `created_window` (clock rule 1).
- **Lock on the OS screen lock.** The extension listens to
  `chrome.idle.onStateChanged` and clears everything on `locked`.
- **Nothing runs on page load.** The extension does nothing until a person asks.
  The planned inline popover would run on a focused field, so it needs its own
  review and cost line (`research/autofill-inline-popover.md`).
- **Where the password prompt lives.** The second password is typed into the
  extension's own page or the native app, never into a page the server serves.
  A tab cannot warn the person about itself: a hostile server controls that
  JavaScript, so the design does not rely on a tab to describe its own trust.

### iPhone AutoFill

The AutoFill extension exits after each fill, so a hold must live outside it. **Relaxed and
Balanced fill with no Face ID, from a saved unlock** (kayg, answer 1: "No Face ID in
Relaxed/Balanced"; this was not the recommendation). The saved unlock is a keychain item that asks
for nothing when read. The first fill, after the saved unlock expires or has been deleted, asks
for Face ID on the device key and writes the item; later fills read it. **Careful keeps no saved
unlock and asks for Face ID on every fill.**

**The accepted limit, said plainly.** Nothing can delete a keychain item when the screen locks, so
a saved unlock stays until it expires, and AutoFill reads it with no Face ID. Anyone who has the
phone unlocked can fill from it for up to the preset's window after the last fill (60 minutes in
Relaxed, 15 in Balanced), and any tightening of the preset ends it at once. kayg accepts that;
Careful is the preset for a phone that should not have it. The saved unlock never holds the account
key, and the app's own lock (clock A) does not depend on it.

| | Relaxed | Balanced | Careful |
|---|---|---|---|
| What is kept | One saved unlock per opened vault: a keychain item (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, in a shared `kSecAttrAccessGroup`, never iCloud, no biometry flag) holding the vault key and its expiry; for a vault with a second password also (transformed key, kdf salt). | Same. | Nothing. |
| Ordinary vault | Face ID on the first fill, then no Face ID while used within 60 minutes. | Same, 15 minutes. | Face ID on every fill (device key). |
| Vault with a second password | Face ID and the password on the first fill, then neither for 15 minutes after typing the password, and no Face ID for 60 minutes without use. | 5 minutes, and 15 without use. | Face ID and the password on every fill. |

So on an iPhone the three presets differ by the app's lock (clock A), by whether AutoFill asks for
Face ID on every fill, and by how long the second password is kept.

Rules for the item:

- **No passcode, no saved unlock, and no device key.** If the phone has no passcode, the item class
  cannot be created, so the phone behaves as **Careful** and the settings page shows the
  preview's one line (`NO_PASSCODE` in `presets-study.ts`): "This phone has no passcode, so
  Secrets asks every time. Turn on a passcode to use Relaxed or Balanced." The same missing class
  also means the `DeviceLocalSeal` key cannot be made (see "Two kinds of unlock"), so **Careful's
  Face ID on every AutoFill fill has no key to use either**. Without a passcode AutoFill itself
  offers "Open infraternal" and the unlock happens in the app with the passkey; the settings line
  stays the one above, so the two places never disagree.
- **Fail closed.** The item stores `created_window`, `last_used`, the two time pairs and the boot
  id (clock rules 1 and 4) and is refused on any mismatch. A reboot therefore always ends a hold.
- **A sliding write per fill.** Each fill rewrites `last_used` and `stored` in the item, which is one
  keychain write (a build-job measurement).
- **Lazy clearing.** No timer runs after the extension exits, so an expired item
  stays until the next fill, the next app open or an app lock. It is never read
  once expired, and that is a test.
- **A biometric lockout.** `biometryCurrentSet` ties the **device key** to the enrolled faces. After
  too many failed attempts iOS locks biometry out, and a changed enrolment invalidates the device
  key of the `DeviceLocalSeal`, so the device can no longer unseal the account key. To confirm on a
  real iPhone before it ships. A saved unlock has no biometry flag, so a lockout does not stop it
  while it lasts. The way back is to unlock with the passkey in the app and seal the account key
  again under a new device key.
- **The boot id is `kern.bootsessionuuid`** (read with `sysctlbyname`); a reboot always
  changes it.
- **A shared access group.** The item is created in a `kSecAttrAccessGroup` that the app and the
  AutoFill extension share, so the app can delete it when the preset tightens (rule 7). Without
  it the app could not see the item and could not clear it.
- **Lock does not delete it.** That is the accepted limit above; it is not a defect to fix in the
  build.

### A vault with a second password

There is no special "codes vault" (kayg, answer 7). A **vault template**, chosen when a vault is
created ("Create a vault for: Passwords, One Time Passwords, Recovery Codes, Credit Cards, API Keys
..."), sets the default item template for new items (#889). **The second password is an optional
setting on any vault**, and the One Time Passwords and Recovery Codes templates suggest it.

The vault with a second password needs the passkey **and** the typed password. Neither opens it alone
(Q12). No reset: the recovery words do not open it (Q13). 12 characters at least,
Argon2id at 19 MiB and 2 passes (Q14). Personal vaults only (Q15).

Cost of one password check, from the grill's measurements (an M1 MacBook Air,
500 logins). **Two different things are in the table: the first two rows are a
full vault open, the third is the key derivation alone.**

| What | Today (1 MiB, random key) | With the password (19 MiB) |
|---|---|---|
| Open a vault, native build, whole open | 5.7 ms | 24.0 ms |
| Save and check, native build | 10.3 ms | 47.3 ms |
| Argon2id alone, in Safari's engine | 1.4 ms | 26.5 ms |
| Peak memory of the whole test process, native | 9.6 MiB | 26.8 MiB |

The 19 MiB is the Argon2 memory; the **26.8 MiB peak of the test process** is
the figure to compare with a limit. In an extension a full open also adds
WebAssembly instantiation, AES-GCM, gzip and XML parsing, **none of which are
measured yet.**

**The iPhone AutoFill ceiling.** One vendor reports about 120 MB per process and
suggests at most 32 MB for Argon2; another says 32 MB or less. 19 MiB for Argon2
is inside the 32 MB advice, but the whole process must stay under about 120 MB.
It must be measured on a real iPhone with AutoFill **before the first build ships**, because
until holds exist every preset pays this on every fill, not only Careful.

Cost notes for whoever builds it:

- Run the check in an extension page of its own (it types a password, it runs no passkey) or an offscreen document, not in the
  worker. WebAssembly memory only grows, so 19 MiB would stay for as long as the
  worker lives.
- A hold removes the prompt, and for a vault with a second password the Argon2id step as well; the rest of the
  open still happens: see "What is held".

## What each preset protects against

"This device" means the device holding the setting. A server that only watches
sees ciphertext in every preset.

| Danger | Relaxed | Balanced | Careful |
|---|---|---|---|
| Someone gets your account key or recovery words | Ordinary vaults are exposed to whoever has them, in every preset. A vault with a second password stays closed in all three: no reset, the recovery words do not open it. | Same. | Same. |
| Someone uses your unlocked device or browser | Up to 60 minutes of ordinary logins after your last use, and 15 minutes after you typed the second password. On an iPhone, AutoFill fills with no Face ID for that time (accepted, answer 1). | 15 minutes, and 5 for a vault with a second password. The same iPhone limit. | About 2 minutes in the app. A fill needs a tap or Face ID. |
| **Someone keeps using a sliding clock** | The clock never ends while it is used. A person at your keyboard who keeps filling stays unlocked. Only the fixed C ends. | Same. | Clock A still slides (2 minutes on the web and the Mac): someone who keeps using the app keeps it open. Clock B and C are not kept. |
| **Someone with DevTools at an unlocked browser** | Reads the held key from `storage.session` for as long as the hold lasts. | Same. | Nothing held between fills, but the page's memory has the key while it is open. |
| **A short sleep without a screen lock** | The hold survives. The extension clears on an OS lock, not on sleep alone. On an iPhone nothing runs when the screen locks, so the saved unlock stays until it expires (accepted, answer 1). | Same. | The extension holds nothing, and an iPhone keeps no saved unlock. A web tab, with clock A at 2 minutes, stays open across a short sleep until its next check on wake; the Mac app clears on sleep (its sleep, screen-lock and user-switch listeners); the iPhone app locks when you leave it. |
| **The platform passkey falling back to the OS passcode** | A person who knows the device passcode can approve a passkey tap. The tap proves a person with the passcode, not the owner. | Same. | Same, on every fill. |
| **A clock set back** | The iPhone and Mac refuse a hold whose monotonic or wall time is before its start or at or past its end. **The extension has wall time and a high-water mark**, so a clock set back after expiry is refused; only a set-back with no wake in between can lengthen a hold there. A web tab checks `Date.now()` and `performance.now()`, and `performance.now()` pauses during OS sleep, so across a sleep only the wall clock is checked. | Same. | Clock A (2 minutes) is still a hold on the web and the Mac, and is checked the same way. Nothing else is held. |
| A hostile server | If it serves changed web code, that code can read anything unlocked in a web tab, whatever the preset: a web tab runs every unlock in served JavaScript and stays exposed until **U22, the extension's check of the served web bundle, is built.** The extension's own window running the passkey does not have this exposure. A preset stored in a web tab's IndexedDB can also be changed by that server, unlike one in the extension or a native app. | Same. | Asking every time is only safe if the prompt is the extension's or a native app's own. |
| **Another installed extension with host permission for the server** | It can ask for the same passkey. The OS prompt appears but its surroundings can be spoofed; if the person approves it gets the PRF output and so every vault of the account. **Accepted by kayg, owner-visible (answer 3).** | Same. | Same, on every tap. |
| **A phone that is left unlocked, or whose passcode someone knows** | Fills with no Face ID until the saved unlock expires (60 minutes after the last fill), even after the screen locks. **Accepted by kayg (answer 1).** Any tightening ends it at once. | Same, 15 minutes. | None: Careful keeps no saved unlock and asks for Face ID on every fill. |
| Malware on your device | Not protected. A held key sits in memory or `storage.session`. | Held for 15 minutes. | Nothing held between fills, but a keylogger sees every password you type, and Careful makes you type most. |

Plainly: a stricter preset narrows the window in which a stolen unlocked device
helps a thief. It does not help against malware or a hostile web page, and it
can make a keylogger's job easier. The setting is about *forgotten laptops and
borrowed phones*, and the copy says so.

### Sleep and screen lock

Round one promised "always lock when the device sleeps or its screen locks". It
cannot be kept everywhere:

| Surface | What we can enforce | What stays open |
|---|---|---|
| Web tab | Reload or close locks it. The idle clock locks it. | A tab left open across a sleep stays unlocked until the idle clock is checked on wake. Both `Date.now()` and `performance.now()` are read on every use and the tab **fails closed** when either has rolled back or passed the deadline. **`performance.now()` pauses while the OS sleeps**, so it catches a wall clock set back only for time the tab was awake; across a sleep, a set-back wall clock is not caught by it (the same gap as the extension's). |
| Extension | An OS screen lock (`chrome.idle.onStateChanged` with `locked`), a browser restart, disabling or updating the extension, and the expiry at read time. | **A short sleep without an OS lock.** Alarms fire on time, not on sleep. |
| iPhone AutoFill | Boot id and uptime checks, the expiry at read time, and tightening the preset. | **The saved unlock after the screen locks**, until it expires. Nothing deletes a keychain item on lock. kayg accepts this (answer 1). |
| Mac app | Sleep, screen lock and user switch listeners. | A forced power loss does not need a listener: nothing is on disk. |

**The iPhone, said plainly.** In Relaxed and Balanced the AutoFill fill reads a saved unlock that
asks for nothing, so Face ID is not asked again until it expires, and it is not deleted when the
screen locks. kayg chose this over asking for Face ID on every fill (answer 1), knowing the platform
cannot close it. Careful keeps no saved unlock and does not have the gap.

### The loosening confirmation

Moving to a more relaxed preset asks for a local confirmation. It is a **local guardrail**
against a person grabbing an unlocked device and loosening it, and it has limits:

- **In the extension this follows the extension-auth design (#801), decided by kayg on 2026-12-11.** A loosening is one passkey
  signature over a single-use challenge, checked on the device against the pinned key, with user
  verification. Presets keeps the 120 second record's storage and clock rules (see "Binding the
  loosening confirmation").
- **The extension:** a fresh passkey tap in **the extension's own window** (see "Two kinds of
  unlock"). It must **never trust a message from the server-served web tab** to say the person
  confirmed: a hostile server controls that tab. A silent WebCrypto key cannot confirm either,
  because it asks for nothing. If the run-time host permission turns out not to let the
  extension's page ask for the passkey, the build job stops and brings the choice back to kayg;
  it does not fall back to a plain dialog on its own.
- **Per surface.** A loosening is a preset change, or one vault's "Ask every time" switch going
  from on to off.
  - **Extension:** one passkey signature, as above. The single-use challenge, the text the window
    shows and the handoff schema cover both kinds of change: `preset from to` and
    `vault_ask_every_time vault_id on to off`. A fill handoff also carries `documentId` and
    `topOrigin`, as the subframe rules require.
  - **Challenge and display, every surface.** The challenge is a structured, domain-separated
    encoding over `(kind, vault_id, from, to, nonce)` with a fresh 256-bit nonce, and it binds the
    immutable `vault_id`. The UI shows the vault's name.
  - **Passkey route (Mac, iPhone fallback, web tab):** a local WebAuthn signature check, with no
    `prf`, user verification required and no server call. The Mac and iPhone keep the non-secret
    pinned key list `[(credential_id, SPKI, rp_id, last_sign_count)]` and its `(generation, digest)` floor locally,
    in the backup-excluded store, and update them whenever an unlocked `AccountDek` verifies a
    newer manifest. Each passkey loosening route refuses before the first unlock has pinned the keys.
    The Swift verifier follows #801 Appendix A, except that `clientDataJSON.origin` must equal
    `"https://" + ` the **matched entry's** `rp_id`. A challenge expires after 120 seconds (monotonic
    `mach_continuous_time` and wall clock, with an exclusive deadline: at exactly 120 seconds it is
    refused, clock rule 4), is
    consumed before verification, and checks run one at a time. It depends on #801's Swift
    verifier.
  - **Every loosening route, after its check** (a signature on the extension, Mac, iPhone and web
    passkey routes, or the OS result on the biometric routes), atomically checks that the current
    value equals `from` before writing `to`, and aborts if it does not. **Any tightening** (a preset
    tightening, or a vault switch turned ON) also clears the pending loosening records and
    in-flight challenges on that surface, so a prompt left open cannot loosen afterwards.
  - **Touch ID route (Mac) and Face ID route (iPhone):** `LAPolicy.deviceOwnerAuthenticationWithBiometrics`
    with `localizedFallbackTitle = ""`, which hides the OS password button. `LAError.userFallback` is
    still routed to the passkey route defensively and never to the OS password, and the app shows its
    own "Use passkey" button (Measure item 7). A fresh `LAContext` for each attempt, with
    `touchIDAuthenticationAllowableReuseDuration = 0`, and `context.invalidate()` in a `defer`. The
    app captures an immutable `{kind, vault_id, from, to}` before evaluating, builds the
    `localizedReason` from it (naming the vault), and allows one attempt in flight. On success it
    checks atomically that the current value equals `from` before writing `to`, and aborts if
    anything changed. It never caches "recently authenticated", never unseals `AccountDek` and never
    extends a hold. Said honestly, it is a local operating system check and not a signature.
  - **Mac without Touch ID, or with it locked out:** the passkey route once #801's Swift verifier
    exists, and refused until then.
  - **iPhone with no passcode:** loosening is refused (it stays on Careful). **With a passcode but
    no enrolled biometrics, or Face ID locked out:** the passkey route once #801's Swift verifier
    exists, and refused until then.
  - **Web tab:** loosening needs an unlocked tab, where the manifest is already in memory, and
    `origin === window.location.origin`. Server-served code can skip it (D491, D500), as the list
    below says.
- **Nothing arrives by sync.** Each device is loosened only on that device, with its own tap or
  Face ID (answer 16, D503).
- In a web tab, a hostile server can skip it: the code that asks is the server's.
- Someone who knows the OS passcode can approve a platform passkey.
- **It never extends an active hold.** A hold that exists keeps the window it was created
  with. The new preset applies to holds made after the change, by a fresh unlock. Loosening
  and then filling again never gives an active hold the looser preset's window.

## Cost, per preset

| | Relaxed | Balanced | Careful |
|---|---|---|---|
| Prompts a person sees | The fewest: about once an hour for the passkey, once per 15 minutes of code use. | Roughly once per 15 minutes, and three times as often for a vault with a second password. | One per fill. |
| Work per fill | One vault open, minus the Argon2id step for a held vault with a second password (see "What is held"), plus one `storage.session` write and one alarm reschedule on a sliding clock. | Same. | One open, one prompt. |
| Resource while idle | Per opened vault, one small stored key and one alarm (clock B); a held vault with a second password keeps the triple and one more alarm (clock C). On an iPhone, one keychain write per fill. | Same. | Nothing held. At most one 60 s cleanup alarm for an abandoned unlock window's intent. |
| Worker wake-ups | Per opened vault, one one-shot alarm at expiry, and one at C's end for a held vault with a second password. | Same. | At most the one intent cleanup alarm. |

The costs are small next to a human's time on a login. They are listed because
the repository's first rule is to measure. **The extension and iPhone numbers do
not exist yet, and the build job must produce them.**

## The default

**Balanced** (kayg, answer 12: "Balanced, no setup question").

- It asks about once per 15 minutes for ordinary logins, and a one-time code
  login costs the typed password once per five minutes.
- A code you use during one sign-in session is covered by one password.
- It leaves Relaxed and Careful as clear steps either way.
- It matches how kayg described the middle.

A new account starts on Balanced without asking, and **so does every new device**: the preset is per
device, so a device newly signed in or paired starts on Balanced and nothing about the pairing note
changes that (see "Where the preset lives"). The setting is found in Settings,
and is offered once, quietly, the first time a vault gets a second password ("How often
should this ask?").

## The escape hatch

**One narrow hatch, not a custom screen.** On a single vault's own settings:
**"Ask every time for this vault"**, a switch. When on, that vault behaves as
Careful whatever the preset. It is not on the preset screen and takes no
numbers.

Why it is needed: the thing people vary is *which vault*, not how many minutes.
Bitwarden's per-item re-prompt exists for the same reason, and it is a guard on
viewing and editing, not on autofill. Ours covers fills too. It costs one
boolean per vault and one check on open. It ships with the presets (kayg, answer 13). **The switch
is per device, like the preset** (answer 16): it lives in the device's own preset store, not in the
vault. Whether it should instead be remembered with the vault is a default to confirm with kayg
(see "What is still open").

We rejected free minutes on each clock, per-surface settings and a "Custom"
state on the card. Each makes one setting into three screens and turns platform
limits into something the person has to understand.

## The second-password nudge

A nudge, not a rule: no blocked save, no warning colour, no red.

### The copy

The copy follows TASTE "Human words, not explanations": no seal, encrypt or key.
The nudge is the shared bottom sheet on a phone and the shared anchored
confirmation card on a desktop (TASTE "A confirmation is a popover on a desktop and a
sheet on a phone"; the preview draws exactly that). The preview's words move to these
when a build job updates it.

> **Keep your codes in their own vault**
>
> Your passkey opens your passwords. A one-time code is meant to be a second
> step, so it works best kept somewhere else. A separate vault with a second
> password does that. You type that password when you fill a code and when you
> open that vault.
>
> **Create a vault for One Time Passwords** &nbsp; Not now
>
> Don't show this again

"Create a vault for One Time Passwords" is the vault template of that name (#889), with the second
password suggested. The person can still turn the second password off, or add it later to any
vault.

Step two, when the person goes ahead:

> **Choose a password for this vault**
>
> You'll type it along with your passkey. We can't reset it, and your recovery
> words can't open this vault either, so keep it somewhere safe. At least 12
> characters.

That is the no-reset warning the grill requires. It states a consequence and
does not scold.

### When it appears

Three moments, each at most once per device unless the person says "Not now"
(then at most once more, 30 days later). "Don't show this again" ends it for
good, the same one tap as the Home Screen nudge.

1. **The first one-time code is saved** into a vault with no second password.
   The save is never blocked. After it succeeds the nudge appears. If a vault with a second
   password already exists, no nudge: the save form preselects it.
2. **Import.** The summary adds one row: "12 one-time codes found" with the
   answer "Put them in a vault with a second password" preselected and "Keep them with their
   logins" next to it. The password is chosen when the person confirms the
   import, in the step shown in the preview. The no-reset warning appears
   there, before the import runs.
3. **Vaults that already hold codes**, once, as a quiet card at the top of
   Secrets (not a sheet), and from then on only a row in Settings, Secrets.

Never during a fill, never while another sheet is open, never twice in a
session. **"Never on the first visit" applies to moment 3 only**: a person who
imports or saves a code on a first visit has just shown they use codes, so
moments 1 and 2 may appear then.

### What the nudge cannot see

Recovery codes saved as notes, files or custom fields **cannot be detected as
codes**. Only a real one-time-code field counts. The Recovery Codes vault template (#889) is how
recovery codes get a place of their own: a vault made from it suggests the second password and
opens new items on the recovery-codes item template. No separate item type is needed for the
removal rule below.

### A login that holds its own code

kayg wants codes in a separate vault. A login item today can hold both. The
orchestrator's earlier recommendation stands: **split the code out** into a vault with a second
password and let fill find the matching code by the site. The nudge does not
move the whole login.

### Removing the second password

kayg decided (answer 8, "Allow removal after a tap"; this was not the recommendation): the second
password **can be removed after a passkey tap and a warning**. The warning says that the vault will
then open with the passkey alone. The removal is never blocked because the vault holds codes, and
no recovery-codes item type is needed for the rule. The tap follows D28 (a fresh tap for
destructive actions). The cost, said plainly: a person can take away the second step from the
codes it protects.

## Interactions

### One-time code fallback (copy, clear)

If a fill cannot reach the code field, copy the code, clear the clipboard about
30 seconds later **only if it still holds our value**, and show a friendly
message ("We couldn't fill the code, so we copied it. It clears in 30 seconds").
It goes through the shared copy helper and toast, and is the same in all three
presets. 1Password clears its clipboard after a fixed 90 seconds (research note),
so a fixed value is normal. If the browser will not let the extension read the
clipboard to check it, the rule is **do not clear**, and the message says so.

### Direct fill and "what will be filled"

kayg wants direct fill on one exact-host match. The prompt says what is being
unlocked for:

> Use your passkey to fill your user name and password on github.com

(the preview draws exactly this line; on an iPhone the first words are "Use Face ID" and on a
Mac "Use Touch ID"), and for a code:

> Type your second password to fill the code for github.com

**The "what will be filled" menu stays on every one-time-code fill, even while a
hold is active.** This is settled (kayg, 2026-12-11, in
`secrets-fill-release.md`: "a fill that includes a one-time code never skips the menu"): a
covered code box would count as a success and the clipboard fallback would not run. So a held
code fill costs one click in the extension's own window, not a password.

The prompt lives in the extension's window or the AutoFill sheet, never over the
Secrets app.

### The planned inline popover

It has its own threat model (`research/autofill-inline-popover.md`). The presets
give it **three rules**:

1. It appears **only** while the ordinary unlock is held. With nothing held it
   shows "Unlock" and nothing else.
2. A popover is opened by a page event, so it can never release anything by
   itself. Release stays a click in the extension's own UI.
3. In Careful it behaves as a plain "Fill from infraternal" entry.

It also **runs on page load** (a focused field), which nothing else here does,
so it needs its own cost line and review.

## What this does not change

- It does not decide which vaults need a password (D24, D495).
- It does not touch job or proxy vaults, which have no second password (Q15).
- It does not make a hostile web tab safe. That is D491's job and U22 is not
  built yet.
- It stores nothing on the server for the presets. They are per device
  (see "Where the preset lives"): no preset record, no preset column, no telemetry.
- It does not let Face ID or Touch ID stand in for the second password. The grill's Q12,
  answer A (agreed 2026-12-01), settled that the typed password is added to the passkey. A
  biometric proves a person at an enrolled device, not the second secret, so it never
  replaces the typed password in any preset.

## What is built first

kayg answered the build-order question on 2026-12-11 (answer 7b): "Ask-every-time + templates first
(Recommended)". So:

- **The first build** is the presets with ask-every-time behaviour, the optional second password on
  any vault, and vault templates (#889). The three presets, kept per device, and the app
  lock (clock A) are in it. **The clock rules it needs are rules 1, 4 and 6 for clock A, and rule 5
  for the extension's pending intents (60 seconds) and its loosening record (120 seconds)**, the
  only things it keeps. **There are no holds:** the extension and iPhone AutoFill ask on every fill
  whatever the preset, and a vault with a second password asks for it every time.
  - **Mac AutoFill** asks the open Secrets app, so it follows clock A: while the app is unlocked under
    Relaxed or Balanced it fills with no new prompt, and when the app is locked, or in Careful, it
    asks for Touch ID (see "The Mac"). It keeps nothing of its own.
  - **A vault with a second password is not held open** in any app: after each use it is closed and
    zeroized, and the next use asks for the password again. Clock A does not keep it open, because
    clock C does not exist yet.
  - **A web tab's clock A** reads two clocks, `Date.now()` and `performance.now()`, and refuses on the
    rollback checks that they allow (a tab has no boot id).
  - **Settings and the gate.** Its Settings list shows clock A's idle time and says that fills and
    second passwords ask every time; it does not show clocks B and C. Because every preset runs
    Argon2id on every fill until holds exist, **the iPhone AutoFill memory measurement ("The iPhone
    AutoFill ceiling") gates this build**, not only Careful.
- **The second build** is the short-lived unlocks (the holds): clocks B and C, **clock rules 2, 3
  and 7**, the extension's `storage.session` holds and the iPhone saved unlock. They wait for two
  more real figures: the Argon2id-free open of a held fill, and the time a full open takes in the
  extension.
- **The hold rules stay in this doc** (clock rules 1 to 7, "What is held", "iPhone AutoFill", the
  extension's rows) as the design for the second build. Until it ships, every fill asks again, and
  a vault with a second password asks for its password every time.

## kayg's answers, 2026-12-11

kayg answered every question on 2026-12-11. Each answer is quoted, followed by what it changes.
The body of this design has been rewritten to match, and where the body and an answer differ,
the answer wins.

1. **iPhone fill:** "No Face ID in Relaxed/Balanced". This was not the recommendation. Relaxed and
   Balanced fill on an iPhone from a saved unlock with no Face ID, and kayg accepts that the saved
   unlock stays readable after the screen locks, until it expires. Careful still asks every time.
2. **Extension opens vaults by itself:** "extension is its own separate peer/app so yse". Yes: the
   extension holds the vault engine, the encrypted vaults and the wraps, and fills with no tab open.
3. **Careful in the extension:** "Passkey in ext window (Recommended)".
4. **Short-lived codes unlock:** "Stretched key, not password (Recommended)".
5. **Loosening confirmation:** "Passkey tap / Face ID (Recommended)".
6. **Mac AutoFill:** "agreed, since our entire app is deep-linkable this should be easy to do. btw
   we need to support both MacOS auto-fill and the keepassXC like auto-type. auto-type is actually
   the feature i am most excited about with infraternal." The helper asks the open Secrets app.
   Auto-type, a global shortcut that types into the focused window, is new work with its own
   design (#888).
7. **Build order:** "i mean the codes vault shouldn't be anything special, it's just a
   template/preset which we can offer at vault creation: "Create a vault for: Passwords, One Time
   Passwords, Recovery Codes, Credit Cards, API Keys..." things like that - which would then get us
   to auto-open new items with a pre--defined template". The codes vault is therefore not a
   special kind of vault. It is a vault template chosen at creation, and the template sets the
   default item template for new items (#889). The second password becomes an optional setting
   on any vault, which the One Time Passwords and Recovery Codes templates suggest. Build order was
   asked again in that frame (answer 7b).
   **7b. Build order:** "Ask-every-time + templates first (Recommended)" (2026-12-11, 20:20 IST).
   The first build is presets with ask-every-time behaviour, the optional second password and vault
   templates (#889). The holds come second, once two real figures exist (see "What is built first").
8. **Removing the second password:** "Allow removal after a tap". This was not the recommendation.
   The second password can be removed after a passkey tap and a warning, and no separate
   recovery-codes item type is needed for this rule (recovery codes come with the vault
   templates, #889).

9. **Numbers and ceiling:** "Keep, no ceiling (Recommended)".
10. **The codes vault's name:** no longer applies, since the codes vault is a template (answer 7).
11. **Preset names:** "Relaxed, Balanced, Careful (Recommended)".
12. **Default:** "Balanced, no setup question (Recommended)".
13. **Per-vault "Ask every time" switch:** "Ship with presets (Recommended)".
14. **Per device or synced:** "Synced, signed". This was not the recommendation. A synced preset
    needs a floor that a hostile server cannot get under, so it cannot put back an older, looser
    preset. **Superseded by answer 16.**
15. **Firefox iframes:** "ask for permission". This was not the recommendation. The extension asks
    for `webNavigation` on Firefox, everyone sees the "browsing activity" install warning, and
    Firefox fills iframes of the page's own origin, checking at fill time that the frame still
    holds the page the gesture named. Iframes from another origin still do not fill, since the
    extension can only reach the page it acts on. **Superseded by answer 17.**

kayg also asked for fill-and-link (#890): on a site no login matches yet, the person picks an
entry, fills it, and the site's address is added to that entry in one action.

16. **Synced loosening, and so per device** (2026-12-11): asked whether a loosening that arrives by
    sync needs a tap on each device, kayg answered: "that would be extremely annoying, make the
    preset per device then". Each device keeps its own preset and its own per-vault "Ask every
    time" switches, chosen on that device. Nothing syncs. This supersedes answer 14, "Synced,
    signed", and removes the synced record and everything built to protect it (D503; see "Where
    the preset lives" and "What changed in round twenty-four").
17. **Firefox minimum** (2026-12-11): asked whether the Firefox extension should need Firefox 153
    or newer, kayg answered: "Yes, require 153." The extension's minimum on Firefox is 153. It
    uses `documentId`, and drops `webNavigation`, its install warning and the address-check
    fallback. This supersedes the follow-up note on answer 15. If `documentId` fails the build
    measurement, the build job stops and brings it back to kayg.
18. **Whether the extension should check synced settings before launch** (2026-12-11): this
    question is moot. kayg agreed it is "invalid because of my last answer", since there is no
    synced setting to check.

The per-device preset (answer 16) is folded into the body: see "Where the preset lives".

## Measure in the build

Seven things are not facts yet. Each has a fail-closed default that holds until its measurement is
done, and the measurement that would relax it. A build job measures them and brings any surprise
back to kayg; it never picks a fallback itself.

1. **A run-time optional host permission that covers the passkey's `rpId`, in the extension's own
   window, with PRF.**
   - Default: the job stops and brings the choice back. No fallback to a server-served tab, a
     plain dialog or a WebCrypto key.
   - Measure: `navigator.credentials.get` with `prf` on Chrome 122 or later and Firefox 153 or
     later, with a PRF output identical to the app's.
2. **Firefox 153 `documentId` without `webNavigation`, and enforcement of `{frameId, documentId}`
   together.**
   - Default: subframes are refused, and the job stops and brings it back to kayg. There is no
     address-based fallback and no `webNavigation` permission.
   - Measure: `documentId` in the injection result, in `MessageSender` and in `tabs.sendMessage`,
     and a mismatched pair is refused.
3. **`activeTab` and cross-origin iframes.**
   - Default: refused, and the person copies the value from Secrets.
   - Measure: `executeScript` into a cross-origin iframe after a context-menu click.
4. **`storage.session` isolation, and the extension-origin IndexedDB.**
   - Default: nothing is stored in `storage.session`, holds behave as Careful and the
     worker-memory handoff is used. If IndexedDB fails or is wiped, the fail-closed rules above
     apply (#801 Appendix C).
   - Measure, on Chrome and on Firefox 153: content scripts can neither read nor write
     `storage.session` (including after a worker restart), and cannot reach the extension-origin
     IndexedDB; and whether "Clear browsing data", "Cookies and site data" or clearing on shutdown
     wipes extension-origin IndexedDB.
5. **iPhone AutoFill: the 120 MB ceiling, the keychain access group, `biometryCurrentSet`,
   `kern.bootsessionuuid` and open timings.**
   - Default: the first build asks every time and has no holds; a missing passcode or an
     invalidated key sends the person to "Open infraternal". If the shared keychain access group
     cannot be deleted from by the app, or `kern.bootsessionuuid` is unavailable, AutoFill keeps no
     saved unlock (it behaves as Careful) and the job brings it back to kayg.
   - Measure: peak memory with the 19 MiB Argon2id on an older iPhone, and the rest as written in
     "What a build job measures before it ships".
6. **Clipboard read permission for the one-time code fallback.**
   - Default: do not clear the clipboard, and the toast says so.
   - Measure: a clipboard read in the extension's contexts on Chrome and Firefox.
7. **The biometric prompt's fallback button.** An empty `localizedFallbackTitle` hides the OS
   button.
   - Default: no OS password in either case. The prompt keeps the empty title, with
     `LAError.userFallback` still routed to the passkey route defensively, and the app shows its own
     "Use passkey" button.
   - Measure: whether a non-empty "Use passkey" title is shown and routes to the passkey route and
     never to the OS password; if so, the build may use it instead of the in-app button.

## What is still open

**Nothing is open.** Every answer of 2026-12-11 is folded into the body above, and answers 16 to 18
close the three questions that were open before (the tap per device for a synced loosening, the
extension's check of synced settings, and the Firefox minimum). The orchestrator ruled that the
one question left over is not asked tonight; it stands as a default.

### Defaults to confirm with kayg

**1. "Ask every time for this vault" stays per device: (a) per device, decided as the default,
confirm with kayg.** Today it is a switch on each device, like the preset, because kayg said the
preset is per device. Nothing is built for the alternative.
- **(a) Per device (the default).** Scope: nothing new to build. Benefit: one rule for everything
  about how often a device asks, and nothing travels. Cost: if you turn it on for a vault on your
  Mac, your phone and a new device do not know, and fill from that vault under their own preset,
  so you switch it on again on each device. A vault that must always ask for something extra has
  the second password, which lives in the vault and is the same on every device.
- **(b) Stored in the vault (not chosen).** Scope: the vault's own sealed data, so every device
  that opens the vault reads it, and turning it off still needs that device's tap. Benefit: a vault
  marked "ask every time" asks everywhere, new devices included. Cost: one more setting that
  travels. Turning it on needs the vault unlocked and saved first, second password included.
  Turning it off on one device turns it off on your other devices as soon as they open the newer
  copy, with no tap there. A device holding an older copy of the vault does not know about a
  change until it opens a newer one.

## What a build job measures before it ships

- The second password check inside an extension page and in an iPhone AutoFill
  extension, on an older iPhone, with peak memory against the 120 MB ceiling.
- A full open in the extension (instantiation, AES-GCM, gzip, XML and Argon2id).
- Keychain write and read time, `storage.session` write time and alarm
  reschedule time.
- The first prompt to fill time in Careful, end to end.
- Whether `activeTab` from a context-menu click lets `scripting.executeScript` reach an iframe
  of another origin in current Chrome. Until measured, the design assumes it does not, and such
  an iframe is refused.
- On an iPhone, in a real AutoFill extension: that the saved-unlock keychain item (no biometry flag) can be created and read with no Face ID in the AutoFill sandbox, **that it sits in a shared `kSecAttrAccessGroup` the app can also delete from (otherwise the app cannot clear it when the preset tightens)**, that the device key with `biometryCurrentSet` can be created and read there, what a biometric lockout and a changed enrolment do to the device key, and that `kern.bootsessionuuid` is readable there.
- **Firefox 153:** that the injection result, `runtime.MessageSender` and `tabs.sendMessage({frameId, documentId})` carry a `documentId` with **no** `webNavigation` permission, so the whole subframe binding of "The fill goes only to the exact origin and frame the intent named" works as on Chrome and the manifest needs no install warning. Mozilla's notes list `documentId` for "webNavigation events and methods, scripting injection targets, and messaging APIs"; that none of our steps needs `webNavigation` is inferred from that list, so it is measured, not assumed. If it fails, the build job stops and brings it back to kayg (answer 17); there is no address-based fallback.
- The Argon2id-free open of a held fill of a vault with a second password (AES-GCM, gzip, XML) and its peak memory, to replace the figures marked not measured above.
- Tests: an expired hold is never read on any surface (the deadline is exclusive); tightening clears every hold on the surface and a missed one is refused by the read formula; a sliding fill never takes a looser preset's window, and a sliding write stores `created_window = min(created_window, new_W)` (a missed tighten clear then a loosen does not restore the wider one); the worked example of clock rule 1 (slide, tighten, loosen, rollback) gives its stated numbers; an extension hold is refused when `wall < created_wall`, `wall < last_seen_wall`, `wall < last_used` or `wall >= expires_wall`, and it stores `created_window` and `last_used`; a web tab refuses when either `Date.now()` or `performance.now()` rolls back; the device seal never leaves the device; stricter takes effect at
  once; `c_expires_at` never exceeds B or A; locking A or B clears C; when C ends while A is still
  open in the iPhone or Mac app, the opened vault with a second password is closed and zeroized and the ordinary
  vaults stay open; when C ends while A (web tab) or B (extension) is still open, the transformed
  key, kdf salt, `t_typed` and `stored_c` are removed and the vault key is kept, refused at read
  time from `stored_c` on, removed by C's own alarm in the extension, and a fill never reschedules
  C's alarm; a reboot,
  a changed boot id, or a clock set back (each of the six refusals in clock rule 4,
  including setting it back after expiry) ends an iPhone hold; tightening the preset
  deletes the keychain items; `TRUSTED_CONTEXTS` is set.
- **iPhone saved unlock tests (second build):** Relaxed and Balanced read the saved unlock with no Face ID prompt; the first fill after expiry asks for Face ID and writes a new item; an expired item is never read; Careful never creates an item; any tightening deletes every item at once; a reboot ends it; each fill rewrites `last_used` and never lengthens the window the item was created with.
- **Second password tests:** removing the second password needs a fresh passkey tap and shows the warning first; with the tap it succeeds even while the vault holds one-time codes; without the tap nothing changes; a vault made from any template (or none) can have the second password turned on, and none is special in the code.
- **Per-device preset tests:** a device with no sign-in or pairing state starts on Balanced with no question; a stored value that cannot be read, or is not one of the three presets, makes the device use Careful until the person chooses; no preset is written to or read from the server, and a changed preset on one device changes nothing on another; the per-vault "Ask every time" switches are stored with the preset on the same device only; tightening applies at once and clears every active hold on that surface (and deletes the iPhone saved unlocks); loosening, and turning a vault's switch OFF, needs that device's own passkey tap or Face ID and does nothing without it; a stored preset put back to a looser value never lengthens a hold that already exists (it keeps `created_window`); the iPhone and Mac stores are excluded from backup, and iPhone AutoFill reads the same file as the app; no pairing note, valid or missing or failed, changes a preset.
- **Extension storage tests:** every item the storage table lists is in the extension-origin IndexedDB, none of this design's state is in `storage.local`, and a content script cannot reach the IndexedDB in Chrome or Firefox; no `runtime.onMessage` handler lets a content script read or write the preset, the switches, the `rpId` or `min_generation`; the manifest has `unlimitedStorage`, and `navigator.storage.persist()` is called from an extension page and `persisted()` is checked; the storage-spy test forbids every Secrets secret in `storage.local` **and in IndexedDB** with no exception (the #801 keys are allowed where #801 puts them and named in the test); a wiped origin leaves the extension unpaired and the re-pair is a first pairing; a store that will not open unlocks, verifies, signs and approves nothing, writes no fresh state, and shows a storage error; a missing or corrupt preset gives Careful with a notice; a first open of a new vault refuses generation 0 and persists the floor only after the verified open; a missing `rpId`, a corrupt or below-1 floor entry, an unreadable floor store, or a known vault (cached ciphertext or a cached `VaultKeyWrap`) with no entry, refuses to open vaults and never defaults to 0; "Pair again" is reachable from every refused state with no unlock; a recovery re-pair keeps an existing Careful (and a missing preset stays Careful) and keeps its switches; "Reset extension storage and pair again" runs only after the person confirms, deletes #801's pinned-key list and floor too, and is a first pairing. **Vault floor tests:** after a pairing or recovery re-pair, each vault's floor is `max(intact local floor, approver floor)`: an approver floor of 5 over a local 3 gives 5, an approver floor of 3 under a local 5 keeps 5, and a listed vault with no local entry refuses a replayed generation-1 envelope when the approver's floor is higher; a vault the approver omits falls back to `generation >= 1`; a `vault_floors` list that is malformed, has an entry below 1 or repeats a `vault_id` fails the whole payload closed and changes no floor. **Known vault tests:** cached ciphertext with no floor entry, and a cached `VaultKeyWrap` with no floor entry, each refuse that vault and leave the other vaults working; a switches entry alone, or a floor seeded from `vault_floors` alone, with no cache, is not known and its first open needs `generation >= 1` (or the seeded floor). **No-loop tests:** after a recovery re-pair no vault is both known and without a valid floor, every vault opens or takes the first-open rule, and none is refused again for partial loss; caching after a verified open writes the floor in the same transaction as the cache, so a crash between them leaves neither; a recovery re-pair whose transaction aborts changes nothing and "Pair again" is still reachable. **Payload gate tests:** while the pairing payload is pending, missing or failed, no vault opens (as well as no loosening, verifying, signing or approving); at the first PRF unlock the payload and `vault_floors` are committed before any vault envelope is verified or opened; a recovery re-pair with a missing or failed payload leaves the corrupt floors and the caches untouched and the vaults refused. **Broken floor store tests:** a floor store that is missing or unreadable while paired refuses every vault and offers the confirmed reset, not a recovery re-pair; a recovery re-pair whose transaction fails offers the confirmed reset; a stale approver floor leaves the vault at that floor, not at 1. **Default before the amendments:** with no `vault_floors` in the payload, no partial-loss recovery re-pair is offered, a refused vault stays refused, and the reset (or a reinstall) is the only way back.
- **Stored-preset tests:** a device with no sign-in state writes `{preset: balanced, switches: {}}` at once, with no question; only `errSecItemNotFound` counts as no sign-in state; any other keychain error fails closed to Careful and writes nothing; the marker is the D151 device sign-in identity (`ThisDeviceOnly`, non-synchronizable, data-protection keychain) and never the `DeviceLocalSeal` or a `biometryCurrentSet` item; iPhone AutoFill never writes the file, and with the file missing, unreadable or corrupt it goes to Careful; after an iOS reinstall (identity present, file gone) the device is on Careful; the stored value deleted after sign-in makes the device use Careful with a notice and does not loosen; leaving a fail-closed Careful for Balanced or Relaxed needs the normal confirmation, and staying on Careful does not; a corrupt switches map with a valid preset makes every vault Careful; an unknown preset makes every vault Careful; clearing a web tab's site data resets it to Balanced; the preset file's backup exclusion survives both an atomic rewrite and an app update.
- **Loosening route tests (Mac, iPhone, web, extension):** each passkey loosening route refuses a `vault_ask_every_time` loosening, and a preset loosening, before the first unlock has pinned the keys; on all four surfaces a value that changed between the check and the write (`current != from`) aborts the write, and a tightening made while a passkey prompt is open clears the pending record so the signature loosens nothing; the verifier checks the origin against the matched entry's `rp_id` and updates its `last_sign_count`; a challenge at exactly 120 seconds is refused; the challenge covers `(kind, vault_id, from, to, nonce)` with domain separation, and a signature for one vault or change does not satisfy another; the Mac and iPhone verifier rejects `clientDataJSON.origin` other than `"https://" + rp_id`; a challenge older than 120 seconds on either clock, or already consumed, is refused, and two checks racing for one challenge let one through at most; a biometric route uses a fresh `LAContext` with reuse duration 0 and `localizedFallbackTitle = ""`, a user fallback goes to the passkey route and never to the OS password, `invalidate()` is called on every path, only one attempt runs at a time, a value that changed between the prompt and success (`current != from`) aborts the write, and nothing is cached as recently authenticated; an iPhone with a passcode and no enrolled biometrics, or with Face ID locked out, and a Mac without Touch ID, use the passkey route when the verifier exists and refuse until then; an iPhone with no passcode refuses.
- **The extension's own window running the passkey with PRF, end to end, on Chrome (122 or later) and Firefox (153 or later).** In particular whether the optional host permission, granted at run time, counts as covering the server's origin (not a fact until measured), that the prompt shows from an extension page or window and never from the worker, that a Firefox pop-up is not used (bug 2026687), and that the PRF output equals the one the app gets. If a run-time grant does not count, the build job stops and asks kayg. It also confirms that a PRF-only unlock needs no server check.
- **Tests for the extension's passkey window** (see "Invariants for the extension's passkey window"):
  the manifest lists the unlock page in no `web_accessible_resources` and has no
  `externally_connectable` and no `onMessageExternal`; a content script or a web page cannot
  create or load an intent; the intent loads only by a single-use `request_id`, a second load
  fails, and a URL parameter is ignored; `credentials.get()` is not called before a click in the
  window; `rpId` is the pinned one and `userVerification` is `required`; the PRF output and the
  `AccountDek` appear in no `storage.*` call (a spy on all of them), no message and no request, in
  any preset; no Secrets key may be written to `storage.local` or to the extension's IndexedDB (reads and writes alike) at all, since the extension holds none there (#801's bearer API key, profile key and pinned keys live in the extension-origin IndexedDB, #801 Appendix C, and are not Secrets keys). **The same spy asserts that the raw second password and its SHA-256 or composite key
  never appear in any `storage.*` call, message or request, in any preset**, and that **in Careful the
  transformed key never appears either** (it is held only in Relaxed and Balanced). A pending
  intent at exactly its 60 second deadline is already refused (exclusive), is refused when
  `wall < created_wall` or `wall < last_seen_wall`, and is swept by its one-shot alarm; a content script can neither read nor
  write `storage.session`, in Chrome and in Firefox (including its fallback). **The spy test is split by preset.** *Careful:* no vault key appears in any
  `storage.*` call (the window opens the KDBX, sends only the one matched login or code, zeroes
  its buffers and closes). *Relaxed and Balanced:* the only secret is the per-vault hold (the
  vault key; for a vault with a second password the triple), written to `storage.session` alone, next to the
  non-secret `last_seen_wall` and the pending records, and never to `storage.local`,
  `storage.sync` or a message. **Clock jump test:** after a forward clock jump and its correction, the read
  that sees `wall < last_seen_wall` wipes every hold and pending record, sets
  `last_seen_wall = wall`, and the next fresh unlock then creates a hold that reads as valid
  (not refused until the old mark is reached); a clock set back by one second wipes too. The pending intents and the 120 s loosening record are in
  `storage.session`, not worker memory: a test kills the worker while the window is open and the
  window still completes. `TRUSTED_CONTEXTS` is set on top-level worker init and before each
  write, and a content script still cannot read the store after a worker restart. **Firefox
  fallback** (no proof that content scripts are refused): nothing is written to `storage.session`.
  A handoff is answered only to its own unlock tab's top frame at the exact page URL. A content
  script, another extension page or a reloaded older window gets nothing. A reload or session
  restore of the unlock window, and a worker restart before the pull, both fail closed. Two quick
  gestures do not cross. An unpulled handoff is gone at its 60 second deadline. **Navigation
  between gesture and fill:** when the tab navigates or redirects to another origin while the
  passkey prompt is open, nothing is sent. That includes a downgrade from https to http on the
  same name, another port, a `pendingUrl` mid-navigation, and a navigation that commits after the
  worker's check, which the content script's synchronous origin check refuses. A fill goes only to
  the recorded frame (never to a third-party iframe of the tab), from the worker and from the
  Careful window alike. A context-menu fill in a subframe records that frame's own origin, and is
  refused when that frame navigates to another origin while the top-level URL stays the same. On
  Chrome a subframe fill without a browser-supplied `documentId` sends nothing, and each of these
  binds nothing:
  - a ping answer whose `sender.tab.id`, `sender.frameId` or `sender.origin` differs from the
    intent's, or whose origin is `"null"` (a sandboxed iframe);
  - a second answer with a nonce already used;
  - an answer after the 500 ms wait;
  - an answer whose `sender.documentId` differs from the `documentId` the injection reported;
  - a frame the extension may not inject into;
  - a gesture whose top-level page has an opaque origin (`data:`, `about:blank`).

  A subframe that moves to another document of the same origin after the ping gets nothing (its
  `documentId` changed). A subframe is checked against its own origin, with the top level against
  `topOrigin`; a cross-origin iframe, which `activeTab` does not let the extension inject into, is
  refused at the injection. The Careful window fills a subframe with the `documentId` from
  its one intent read. **Firefox iframe tests (153 or later):** the Chrome subframe tests above pass
  unchanged with the injection's `documentId`, the ping and `tabs.sendMessage` with `documentId`,
  and the Firefox manifest has no `webNavigation`. A build test sends `{frameId, documentId}` together on Firefox 153 and checks that a mismatched pair is refused; neither manifest asks for `webNavigation`. The `prf`
  property is absent from anything sent; a loosening record at exactly `expires_wall` is already
  gone (exclusive deadline), is refused when `wall < created_wall` or `wall < last_seen_wall`,
  and is consumed on the first attempt whether it passes or fails (a second attempt finds
  nothing); a loosening tap loads no PRF output and no `AccountDek`, and leaves no hold and extends none.
- **How a loosening tap is verified, the pinned credentials and the extension's fetch path**: their
  tests belong to the extension-auth design (#801). Presets adds its own: a loosening before the
  first unlock has pinned the keys is refused, and so is one after a missing note or a
  note with the wrong nonce, AAD or digest (the note carries no preset content); two loosening records for the same change carry
  different challenges; two checks racing for one record let one through at most; an old
  assertion for the same change, replayed, is refused.
- **The version floor** (`min_generation`): a rollback test (an envelope with `generation` below
  the stored floor) is refused and leaves the floor unchanged; a vault that verifies raises the
  floor to its generation; and a forged test, an envelope whose header carries a very high
  `generation` but whose tag, `vault_id` or `account_key_binding` fails, is refused and does
  **not** raise the floor, so the next genuine vault still opens.
- **Device key and seal storage** (iPhone and Mac): a test reads back that the device key is
  `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` with `kSecAttrSynchronizable = false`, and
  that the seal blob is a `ThisDeviceOnly` keychain item or a file with `isExcludedFromBackup`,
  and on the Mac that both items are in the data protection keychain
  (`kSecUseDataProtectionKeychain`);
  on a phone with no passcode the key is not created and AutoFill offers "Open infraternal".
- The small `DatabaseKey` addition in the keepass-rs fork (pre-derived transformed key bound to `kdf_salt`), with a test that a vault opens from (vault key, transformed key, kdf salt) and never from a raw password or a password hash, and is refused when the file's `kdf_salt` differs.

## Preview

The mockup is a preview inside the product, as D452 and TASTE "Process" require:
`apps/tracer/src/shell/sections/presets-study.on-demand.ts` takes the body of the
real Secrets page in the shell, so the window, sidebar, title pill, theme and
toast are the product's own. It is mounted from `secrets.on-demand.ts` inside
`if (__CLUSTERS_PREVIEW__) {}` and only when the address has `?presets=`, the same
way the new-vault and host-roles mockups are, so a production build holds none
of it. The words and numbers live in `presets-study.ts`, with a unit test.

Open it on a preview build at `/?mock=1&proto=product&presets=<frame>#/secrets`,
with `&preset=relaxed|balanced|careful` and `&device=web|phone|mac`. Frames:
`settings`, `loosen`, `loosen-error`, `no-passcode` (phone), `vault` (the "Ask
every time for this vault" switch), `nudge` (moment 1), `card` (moment 3),
`password`, `password-short`, `password-mismatch` (step two: the password asked
twice, and its two errors), `import` (the summary, the choice and the password step
with the no-reset warning; its button is "Create vault and import", or "Import 528
items" when the codes stay with their logins), and `fill`, `fill-code`, `fill-held`
(the prompt, drawn as the extension's own window, the Mac's AutoFill sheet or the
iPhone's AutoFill sheet and marked as a drawing, because that surface is not part of
the app). `&device=mac` is not the web: its own word, "AutoFill" and auto-type that
ask the open Secrets app: they work while Secrets is unlocked under Relaxed and Balanced, ask for
Touch ID when it is locked, and ask for Touch ID on every fill in Careful (a Touch ID prompt is drawn). On an iPhone the
drawing asks for Face ID on every fill in every preset (option b of an earlier round); under the
answers it asks once in Relaxed and Balanced and every time in Careful.

**The preview predates kayg's answers of 2026-12-11.** It still names a "codes vault" (a name answer 7 removed), draws Face
ID on every iPhone fill, offers fallbacks the answers removed. A
build job updates its words and frames to this design, in `presets-study.ts` and its unit test, before
anyone reviews them again. The notes below describe the frames as drawn.

Choices made in the preview, so a build job does not reopen them:

- **The phone's loosening question names Face ID, not a passkey** and says what changes there: the
  app's lock and the second password, while AutoFill's saved unlock fills with no Face ID in the second build.

- **"What each one means" shows all three presets' lines at once.** The shared
  choice card shows only the selected row's line, below its card, so a person could
  not read Relaxed before pressing it. The preview keeps the shared card for the
  choice and adds one plain list of the three lines under it; pressing Relaxed
  never opens a question before they could read it.
- **A confirmation is the shared card on a desktop and the shared bottom sheet on a
  phone** (TASTE, behaviour; `openBottomSheet`, `mountConfirmTip`), with the same
  words and the same buttons. `&confirm=tip` draws the card on a phone too, to review
  the shared card at phone width.
- **The vault switch's explanation sits below its card**, as every Settings help
  does (TASTE, layout), through the setting row's own `note`. The host-roles mockup
  keeps its help inside the row for a switch with a state-dependent sentence; this
  switch has one fixed sentence, so it follows the rule.
- **The fill drawing's prompt is the loudest line**; the list under it has no
  heading of its own, so it cannot outrank the prompt.

It uses the shared choice card, the shared key and value list, the shared
setting row, the shared confirmation (`mountConfirmTip`), the shared bottom sheet and
the shared toast. Two shared parts changed in `packages/ui`, each with its own
commit and tests:

- `createKeyValueList` takes `plain: true` for a row that is a sentence or a status.
  It is two inert `<span>`s (no button, no copy text, no focus, no hover tint), and
  it wins over `press`. A wrapped value of any row now starts at the leading edge on a
  phone (only a short value or a middle-ellipsis identifier is end-aligned).
- The confirmation card is one `minmax(0, 1fr)` column, and a named confirmation
  stacks its actions under 480 px, so "Keep Balanced" and "Confirm with passkey" no
  longer run past a 375 px card.

Captures from a real build with the preview flag set are saved outside the
repository under `$HOME/.cache/codex-scratch/jsec-presets/evidence/r3/`: 1440 by
900, 393 by 852 and 375 by 667, in Paper and Ink, with worst-case content (the
longest sentence on the narrowest phone, a password too short or mismatched, a failed
passkey tap). Each phone capture is also measured against the viewport. The shared
parts have before and after captures in `evidence/r3-before/` and `evidence/r3/`.
