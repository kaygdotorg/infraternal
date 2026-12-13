# Two trust designs, compared

**Issue:** #931 (context: #801, #930). **Date:** 2026-12-12.
**For:** kayg's choice on 2026-12-13. **Status:** a review. It decides
nothing and edits neither design.

**Revision 10** fixes the three items of Astra's re-check of r9
(`95a8acf341`): the extension's key gets no local session exclusion, and
that is a stated limit with the extension's warning (§5.5, §5 limits,
Q19); a pin is a lower bound, so no client can prove its Secrets are the
newest (§5 limits, gates, Q18); losing the only passkey with a wrap is
not "losing nothing" (§3, Q7).

**Revision 9** fixes exactly the four items of Astra's review of r8
(`acd50134df`): served sessions and CLI or app approval keys never
overlap on a device (§5.4 step 1, §5.5; r10 states the extension's key
as a limit); one-use, per-boot nonces on delegations
(§5.5, Q19); kit-only recovery cannot prove its Secrets are newest (§5
limits, Q18); and every owner-facing promise names its limit (§0, §1,
§3, §6, §7).

**Revision 8** answers Astra's RED review of r7 (`560fd2bca3`, 3 P1,
3 P2, P3). The rule this round: fix what is simple, and where a fix
would need a big new mechanism, stop claiming it and state the limit
(new "Limits: what this does not protect", end of §5).

- P1-1: receipts protect only the devices they come from. The client
  lists the devices its clients know and says others may exist. Freezing
  happens only on a conflict a device itself sees. Hidden devices,
  separated histories and other people's devices are stated limits
  (§5.4, Q13).
- P1-2: a device whose infraternal agent holds any of the person's CLI
  or app approval keys refuses served-tab keys (r10: the extension's key
  is not covered and only warns). Elsewhere, the screen says the operator can do
  anything the person could do in that session, with lasting effect.
  The approver, not the link, picks "installed client" or "served tab"
  (§5.3, §5.5, Q19).
- P1-3: a served key needs the person's own right **and** an
  installed-client delegation, on company devices too. Each device cuts
  live sessions at the end of the length on its own monotonic clock and
  forgets delegations on reboot. Late delivery and held-back removals are
  stated limits (§5.5).
- P2-1: the device confirm is spelled out: installed-only import, what
  the link binds, ack versus conflict report, diverged devices,
  what is written before the ack, headless devices, and no console visits
  for fleet offboarding (§5.4, §6).
- P2-2: the reset record names the new signing key, its vault reader key
  and the optional kit's keys; the sole self-hosted owner and the kit
  versus neither cases are separate (§5.4, Q18).
- P2-3: the managed browser is a company client everywhere; the server's
  computer is a company device and refuses; Q2–Q4 are marked decided by
  D520; Q6a, Q7 and Q16 are made consistent; "epoch" and "ack" are
  explained.
- P3: the #951 pin is `d969f326e8`; work it defers is listed outside the
  estimate; the total is about 90–135 lane-days.

**Revision 7** answers Astra's RED review of r6 (`9ecc78a386`, 2 P1,
3 P2, P3s) and folds in the device-side plan
`docs/design/device-checks-every-open.md` (`jd491q3-plan` `598578c2f7`,
#951):

- P1-1 (split view after a reset): a reset is one record signed by an
  old member **and** the new key, bound to the deployment, person, parent
  and epoch. A device counts as protected only after it adopts the epoch
  and acknowledges it to the installed client end to end. Two resets for
  one epoch freeze the person on that device until its console decides.
  Devices that never hear stay listed as unresolved (§5.4). Old wraps,
  salts and keys are refused by every device that adopted the reset, and
  open no new vault generation. Offboarding uses the same acks (§6).
- P1-2 (served tabs): after going private, a served tab is never in the
  set, never gets a wrap and never reads a vault. It gets an explicit,
  expiring grant from an installed client, enforced by the destination,
  and the operator's power is stated (§5.5, Q19).
- P2-1: no short codes anywhere. Every approval and re-confirm uses
  D498's 256-bit one-use link or QR, binding the approval key, rights and
  roster head (§5.3).
- P2-2: Q14 is an accidental-use guard with a named local source, an
  unknown-state rule and the extension covered. It asks for a D521
  exception. §6 no longer says "never" about company endpoints.
- P2-3: recovery and signer decisions (Q6, Q8, Q10, Q12, Q18), the kit
  carries a vault reader key, and the D505 and D515 cases.
- Apple: the "only P-256" contradiction is fixed; the gate tests are
  listed (§3).
- Costs: the common work is now the device-checks plan's 19–25 days,
  and its overlap with the person rules is removed. Total about 90–130
  lane-days (§4).

**Revision 2** answers the strict RED review of `d412156325` on #931:

- P1-1 (an admin re-keys a person): §1.3, §5.1, Q3.
- P1-2 (the server decides access today): §1.3, §4, §5.2, Q4.
- P1-3 (the tier follows the account, not the client): §1.5, §5.4, Q5.
- P2-1 (the apps cannot use a self-hosted passkey): §3, Q6.
- P2-2 (one signer or a list): §3, §4, Q7.
- P2-3 (XSS in a proxied app): §1.2, Q8.
- P3 (cites, device re-key, update floor, join keys): §1.3, §5.7, Q9.

**Revision 6** answers the strict RED review of r4 (`cf46ce5f44`, 1 P1,
4 P2, 6 P3) on top of r5:
- P1: going private is a full reset, done by the first installed client
  itself, with an out-of-band code check (§5.4, Q13).
- P2-1: no verifier ever trusts where a tap happened (§3, Q17).
- P2-2: approval keys on company devices and the server's computer
  (Q14).
- P2-3: any set member may remove the kit (§3, Q15).
- P2-4: the D504 amendment for file keys (Q16).
- P3s: full paths; the Keychain key is exposed like a file key; the retire
  list and server ordering of removals; the owner kind shown at join;
  the fake "prod" device from a stolen join key; the DNS token scope
  (Q8).
- The costs are itemised: about 75–110 lane-days.

**Revision 5** follows kayg's "just make sure that the key is PQC".
Every approval key is now a D434 composite ML-DSA-65 + Ed25519 key in
every place it is stored (§3). On iOS and macOS 26, the ML-DSA half lives
in the Secure Enclave. Passkeys are classical, so they unlock that key
and never sign a roster change themselves. This replaces r3's passkey
signers (Q7). Q12 is new.

**Revision 4** follows kayg's further answers (2026-12-12, verbatim):

- Q8 "Drop it (Recommended)" and Q10 "Stores + infraternal.com only
  (Recommended)" are decided (§7).
- On keys in the apps: "how does the CLI now have full functionality? i
  think tying a secure enclave to this is the wrong idea. It should be
  possible to store keys normally as a file too", "nah this won't
  work!" (to a preference ladder with no approvals from servers), and
  "secure enclave where available and automatic OR use a file". Every
  client now holds a full-power approval key, in the Secure Enclave when
  there is one and in a file otherwise (§3, Q6).

**Revision 3** follows kayg's first answers (2026-12-12, verbatim on
#931):

- Q3: "why not tie it to all of their passkeys and why only the first
  key?" A person is now their **set of keys** (§3, Q3), and passkeys can
  be members of it (Q7).
- Q2: "agreed but for all of these questions, please think about it from
  an enterprise perspective as well that a company needs its employees to
  have access to al ldevices, would this design work there?" This adds a
  new §6, the enterprise pass, and an enterprise line on every decision.
- Q4: "agreed but wasn't this already in the untrusted server plan?" Yes:
  it is D491 Q3. Q4 is now about building it.
- Q1 and Q5: "Decide after revision". Both are kept, with the enterprise
  view added.

**What is compared:**

- **Signed web r8:** `docs/design/signed-web.md` on `signed-web-paper` at
  `f61eb1e597`. It has had eight strict reviews and all eight were RED.
  The latest, REVIEW-8, has one P1 (the proxy's DNS credential) and four
  P2s (hold ordering, hold retention, the genesis offer, proxied backends).
- **Astra's proposal:** `docs/design/trust-simpler-proposal.md` on
  `astra-trust-proposal` at `03cedecd15`.

Code anchors are on `origin/dev` `2cde55eb29` unless a line names a
branch. JU5F means `ju5f-anchor-gated-roles` `8f609432f4`, which is not
landed.

## 0. The answer in plain words

kayg's goal (2026-12-12): *"we can't protect from the root process / the
usecase here is that we protect the user from the server (basically the
admin cannot see their traffic)"*.

- **Today neither design meets the goal, because the server decides who
  may open what** (§1.3). The server signs terminal permits from its own
  database, and mesh reach comes from the server's owner table. D491 Q3
  (2026-12-08, `DECISIONS.md:7368–7371`) already decided that each device
  checks opens against the roster ("Your device signs each open"). That
  decision is not built yet. Every path below needs it first, and it is
  the largest piece of work in every path.
- **The roster lets an admin take over a person** (§1.3). An admin can add
  a device owned by anyone, replace the key of anyone's device, and remove
  a person and add them back under the admin's own key. Astra closes all
  three. r8 closes none.
- **Signed web r8 does not meet the goal for anyone who uses a browser
  tab.** Its own claim (viii) says so. Its heavy machinery (key classes,
  assertions, W, activation, cancel, held generations) limits lasting
  grants, not reading. Against root, it gives detection only.
- **Astra's proposal meets the goal for people who use installed code**,
  once devices enforce access, on the devices and access paths they
  trust, within the limits of §5. Installed code means the apps, the CLI, or
  an extension installed from a store. It is honest that a plain tab
  cannot be private.
- **A plain tab served by the server can never be private from root.**
  Root chooses the code, and the code sees the plaintext (D500's own
  limit). Worse, a plain tab that holds passkey-wrapped keys exposes the
  person's *other* clients too, because the same passkey opens the same
  wraps (§1.5). So privacy is a property of the **person**, not of the
  client.
- **Recommendation: a hybrid (§5).**
  - Take Astra's person-owned roster. A person is their set of keys:
    passkeys, apps, the CLI and the extension. Only keys in that set can
    change it.
  - Every device has an owner: a person, or the company (the
    deployment). Admins grant access to company devices. Only the person
    grants access to their own devices (§6).
  - Build D491 Q3: devices enforce access, and server permits can only
    narrow it.
  - A person becomes private when they set up their first installed
    client. That step is a full reset: only the new key stays in their
    set, older devices and grants wait to be confirmed again, and every
    vault gets new keys. Each device must send a receipt for the reset
    before the client calls it protected.
    Until then the person is server-trusting, and the product says so.
  - After that, a plain tab gets only a short delegation from an
    installed client, never to a device whose infraternal agent holds an
    approval key, and the operator can use it until it ends. The
    extension's key has no such guard: it is protected only by the
    warning in §5.5 (see Limits).
  - Some things are stated limits, not fixed: devices the server never
    showed you, histories it keeps apart, what a served-tab session does
    while it lasts, and whether Secrets restored from a kit alone are the
    newest (§5, limits). No promise in this paper is stronger than that
    list.
  - Drop r8's wait-and-cancel machinery. Close the XSS case by moving
    proxy names out of the account's name instead.

## 1. Does each design meet the goal?

### 1.1 Who "the admin" is

The goal names the admin. In our classes that is class B: root on the
server's machine, the operator of a hosted account, or whoever holds the
TLS key (r8 §2). In a self-hosted deployment it is usually also the
*roster* admin. A design fails the goal if the roster admin can give
themselves access to someone's devices, even when every piece of code is
honest.

### 1.2 Signed web r8

| r8 claim | True? | Concrete attack |
| --- | --- | --- |
| §1 item 1: S2 closes class A on every engine | Only once S2 and its invariants ship. Today the server loads `--tls-key` itself (`server_tls.rs:7–20`), so A = B. | Not an r8 bug, but nothing r8 promises holds today. |
| (i) a copied seed signs nothing once the page closes | True. | Irrelevant to reading: the replaced page reads everything while it is open (viii). |
| (iii) a lasting grant needs two prompts W apart | Holds against an honest keeper only. Against A or B it is detection only, also after S11 (r8's own text). | Root orders the activation before any cancel. A browser-only person can see both prompts in one visit. |
| (iii) against a non-root attacker | **True, and r1 of this review left it out.** | An XSS bug in an app the proxy publishes under the account's name reads the PRF output (REVIEW-8 P2-4) and opens the signer. Against that attacker the server and keeper are honest, so W plus cancel would catch the grant. Q8 answers this differently. |
| S11: "A can no longer sign heads" | **False** (REVIEW-8 P2-3). | `roster_genesis_start` builds the `GenesisOffer` in the API, with the keeper delegation (JU5F `roster_genesis.rs:306–311`), and the admin's tab signs it on the silent path. A fakes a fresh or regenesis state, and every verifier that bootstraps from that genesis accepts A's heads. |
| Q9(a): refusing proxy names under the account's name closes (x) | **False for root on a proxy device** (REVIEW-8 P1-1). | A zone-scoped DNS token in `<state>/proxy-secrets/` (`crates/plugins/proxy/src/custody.rs:13–14`) issues a certificate for `x.<account name>`. A page there gets the PRF output. |
| Hold rule: V equals the chain once holds end | **False** (REVIEW-8 P2-1, P2-2). | Two conflicting `ReplaceMachineKey` leave V on the attacker's key. A burst of more than 512 deltas during a hold leaves V stuck (`RETAINED_DELTAS = 512`, JU5F `limits.rs:43`). |
| Admin powers and server-decided access | **Not addressed.** | §1.3. |

**Verdict:** r8 does not meet the goal for tab users, and it says so. For
installed clients it needs the same §1.3 fixes as everything else. Its
lasting value is S1, S2, S6 and S11, which harden against class A and
against downgrades.

### 1.3 Holes in today's code that every path must close

**(a) The server decides access.** Neither design's roster rules matter
against a hostile server until this is fixed.

- Terminal opens are allowed by a **coordinator-signed node permission**
  (`crates/plugins/remote/src/node_permission.rs:1–14`). The server checks
  ownership in its own database before signing it
  (`crates/infraternal-server/src/websocket/session_permit.rs:1–8`). The
  browser's mesh lease takes the same path (`session_permit.rs:6–7`,
  `opener.ts` step 2).
- Mesh reach between devices of the same owner (`OTHER_MACHINES = Deny`,
  same-owner starter) is compiled from the server's SQLite:
  `remote_hosts.owner_id` (`crates/plugins/mesh/src/settings.rs:225–236`).
- **Attack:** the server signs a permit for its own client key to open a
  terminal on Mira's laptop, or edits `remote_hosts.owner_id` so its device
  is "Mira's". The roster is not consulted.
- D491 Q3 already decided the fix: the open carries the person's device
  signature, and the destination device checks it against the roster. It
  is not built. The extension's opener refuses every open because it has
  no roster check yet (D502, `apps/browser-extension/src/opener.ts:1–30`).

**(b) The roster gives admins power over any person.** These are on dev
already, not only on JU5F.

- **Add a device for anyone.** The `Approver::Admin` arm checks only that
  the admin exists (dev `apply.rs:154–159`; JU5F `apply.rs:174–179`).
  `check_person_scope` runs only for `Approver::Person`. An admin signs
  `AddMachine { owner: Mira, … }` for a laptop of their own.
- **Re-key Mira's existing device.** `ReplaceMachineKey` goes to
  `check_key_replacement` (`apply.rs:342`), which checks no owner. The
  record's own doc says so on purpose: "an admin may do the same for any
  host" (`record.rs:184–186`, R1-N (b), D496). Swapping the key of Mira's
  laptop is worse than adding a new device: Mira's real laptop is locked
  out, and the admin's key is trusted in its place.
- **Re-key Mira herself.** Devices are owned by `AccountId`
  (`record.rs:186`). `RemovePerson` retires the key but keeps the account
  (`apply.rs:755–761`). `AddPerson` refuses only while a live key exists
  (`apply.rs:318–323`). The admin signs `RemovePerson(Mira)`, then
  `AddPerson(Mira, admin's key)`, and from then on signs as
  `Approver::Person(Mira)` for anything of Mira's. A key swapped at
  Mira's first invite does the same.

r8 keeps all three powers. Astra closes all three: personal changes need
`Approver::Person`, and the identity is "keyed by its original public-key
digest", so "removing and recreating a person must leave the old
resources pinned to the old identity".

### 1.4 Astra's proposal

| Astra claim | True? | Concrete attack or gap |
| --- | --- | --- |
| "Never accept a server-issued permit alone" | True as a rule. **Its cut-over plan does not cost it.** | §1.3 (a). Astra's §"Cut over once" lists JU5F, JSIGNER and JSETUP, but not the permit and mesh-policy rewrite. |
| "The server never supplies the program that sees private data" | **False today, for distribution.** The server serves the extension zips at `/downloads/` (`web_assets.rs:112–113`, #784). | A replaced install page links a trojan extension, and the person approves it. r8 §2 already rules this out. **Fix:** Q10. |
| Admin-started adds need the person's signature | True as a rule. **The first key is underspecified.** | When Mira is invited remotely, the admin's `AddPerson(key)` gets Mira's key somehow. Through the server, root swaps it. Out of band (QR or link over chat), it is only as good as that channel. Say so in the invite copy. |
| Delete reusable join tokens | Breaks the D449 unattended setup key (`DECISIONS.md:6730–6740`, "a setup key … admits a machine without a person present"). | A regression, not an attack. Q9 keeps a narrower key. |
| Root on the server sees only metadata | True for off-server endpoints. Not for the server's own device (D512). | Astra handles it ("a server-host terminal cannot be private from its operator"). |
| Personal approval key in an installed client, unlocked by a passkey | **The apps cannot use the passkey for a self-hosted address.** | §3. |
| Extension tab isolation | True on Chromium and Firefox desktop, if installed independently. | Root can still phish with the same RP ID. That is harmless only if no key is wrapped under that PRF. Astra requires exactly that, which forces §1.5. |

**Verdict:** Astra meets the goal for installed clients, but only after
§1.3 (a), and only within the limits in §5 (hidden devices, served
sessions, kit-only recovery). Its cost list leaves that out. It is honest about plain tabs.

### 1.5 The tier follows the person, not the client

r1 of this review said "the tier follows the client". That is wrong
while the plain tab keeps D508's passkey-sealed signer and the vault
DEK wrap (D509 splits only the salt).

- **Attack:** Mira uses the Mac app (private) and, once, a plain tab.
  Root serves that tab a page that asks for her passkey with both salts.
  The PRF output opens her account signer and her vault DEK. Root now
  signs `Approver::Person(Mira)` changes and decrypts Secrets that the Mac
  app wrote. The Mac app never ran bad code, and it is compromised anyway.
- **A separate PRF salt does not help.** The caller chooses the salt, so
  root's page asks for the private salt too.
- **A separate passkey under the extension's own RP ID** would be out of
  the origin's reach, but it works in one browser only, and the apps
  cannot use it.
- So a person whose keys are wrapped under the account's passkey is
  server-trusting on **every** client. A person is private only if none of
  their signing or reading keys is wrapped where the origin can reach it.

Options and recommendation: §5.4, §5.5, Q5 and Q19.

## 2. The extension tab, platform by platform

**Does it fix "the server serves the web app's code"?** Yes, where it
runs. Chrome and Firefox sign the extension's code into its package and
forbid remote code (README §Website releases). An extension page is a
separate origin that root's page cannot script. **Conditions:** it is
installed independently, not from `/downloads/` (Q10), and updates come
from the store or the pinned feed. Today's extension is a helper, not
that tab: the server's page drives the UI, and the extension holds keys
and runs the peer wasm (`apps/browser-extension/src/opener.ts:1–30`). Moving the UI into the
extension is new work. The release has 347 files and 7.1 MB (r8 §4.9).

**Passkeys from an extension page:** Chrome 122+ and Firefox 150+ let an
extension page assert an RP ID for a host it has permission for
([MDN](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Use_the_web_authn_api),
[Chromium announcement](https://lists.w3.org/Archives/Public/public-webauthn/2023Dec/0078.html)).
`clientDataJSON.origin` is then the extension's origin. Safari was not
checked.

| Platform | Extension tab works? | What a person gets |
| --- | --- | --- |
| Chrome, Edge, Brave on desktop | Yes. Unmanaged Chrome on macOS and Windows blocks off-store installs, and D427's *private* listing reaches testers only. An unlisted listing is needed. | Private client. |
| Firefox desktop | Yes. Mozilla-signed XPI (D427). | Private client. |
| Safari on macOS | Only inside the Mac app. Not built. | The Mac app (`apps/macos`) is the private client. |
| iPhone and iPad, Safari tab | Needs an app container. Unmeasured. | The iPhone app (`ios/App`, D506) is the private client. |
| iPhone and iPad, Home Screen web app | **No** (r8 §4.3; a device test is outstanding). | Server-trusting only. |
| Android, Chrome | **No.** There are no extensions and the repo has no Android app. | **No private client on Android today.** |
| Android, Firefox | Extensions yes. Passkeys from an extension page unmeasured. | Possibly private, for a few people. |

**Conflicts with decisions:**

- **D508:** the tab keeps its own device key. Its passkey-sealed signer
  conflicts with privacy for that person (§1.5, Q5).
- **D506:** the plain tab can keep full use as an approved device. A
  private person's tab is then exposed while open, by that person's own
  choice of rights.
- **D500, D491 Q2:** the extension changes from checking the served page
  to *being* the page.
- **D505, D509:** the passkey-alone second browser and the server-page
  signer unlock end once a person goes private (Q5).

## 3. The approval key: where it lives, how a person authenticates, and loss

**Authenticate in the apps (review P2-1).** Apple apps can use a passkey
only for domains in the app's associated-domains entitlement ("Your app
can't use passkeys to authenticate for services that you haven't
configured as the app's associated domains",
[Apple](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys)).
A wildcard can cover the hosted `*.my.infraternal.cloud`, but never a
self-hosted domain. So in the private tier, D504's "authenticate" must be
**local**.

**Every client holds a full-power approval key (kayg, r4).** kayg: "how
does the CLI now have full functionality? i think tying a secure enclave
to this is the wrong idea. It should be possible to store keys normally
as a file too", and then "secure enclave where available and automatic
OR use a file". So:

- Every client gets its own approval key in the person's set, with the
  same powers as every other member (D506). That covers the apps, the CLI on a laptop or on a VPS, and the
  extension. A person who runs the CLI on a VPS can approve from it.
- **Where the key goes is automatic.** It goes in the Secure Enclave when
  the device has one. On a Mac without one it goes in the Keychain, with
  no hardware wrap, and otherwise in a plain file. A Keychain item
  without a hardware wrap is exposed in the same way as a file key
  (below, Q6). The person
  never chooses, and nothing is refused for lacking hardware.
- There is no preference ladder and no "servers never approve" rule.
  kayg rejected the ladder: "nah this won't work!"
- **A later option, not part of this design:** a security key or a TPM
  as another place for the key.

| Client | Where the key lives | What "authenticate" is (Q6) |
| --- | --- | --- |
| iPhone, and a Mac with a Secure Enclave (the app, or the CLI through a small Swift helper) | The ML-DSA-65 half in the Secure Enclave, automatically. The Ed25519 half in the Keychain, this device only (§3, post-quantum). | Face ID, Touch ID or the device passcode, enforced by the key's access control on every use |
| A Mac without a Secure Enclave, or an OS before 26 (the app and the CLI, each with its own key) | Both halves in the Keychain, without a hardware wrap (D506), one Keychain item per client | The same confirm, and the Mac's login password if the Keychain item asks for it |
| The CLI on Linux, Windows or a VPS | The 64-byte composite seed in a file, readable only by the person's OS account (mode 0600) | The exact change is shown, and the person confirms it. If the person set the optional passphrase, they also type it (Q6). |
| Extension tab | The composite seed in extension storage, sealed as today's profile key is. It is exposed like a file key to anyone who can read the browser profile (Q6b). On a Mac with a Secure Enclave too: an extension cannot use the enclave, so this is a stated exception (Q16). | The account passkey from the extension page, for user verification only. Nothing is wrapped under its PRF. |

**What a file key means.** Whoever can read the file can approve as
that person. That includes root on that computer, a backup of it and a
stolen disk. This is the same as an SSH private key. D506 already accepts
the same exposure for the Keychain key on a Mac without a Secure Enclave. A person who approves
from a VPS trusts that VPS's root with their access. The device's
details say which kind of key it holds ("in the Secure Enclave" or "in a
file on this computer"), and removing that one key from the set ends its
power.

The word on screen stays "authenticate" (D504). OIDC (D486) can sign a
person in to the server but cannot be the private tier's authenticate,
because the server sees it. Hosted accounts could also use the passkey in
the apps. That adds nothing private, because the check is local anyway.

**A person is their set of keys (kayg, Q3).** Today the roster holds one
person key per account (`apply.rs:318–323`). Revision 3 replaces that with
a **signer set**:

- **Who is in it.** The approval key of each app, CLI and extension the
  person sets up. While the person trusts the server, also one key
  that each of their passkeys **with PRF** opens (below). After going
  private no passkey opens anything that signs. The kit (D499,
  optional) can hold one offline key in the set. Every member is a D434
  composite key, so the whole set is post-quantum.
- **Who changes it.** Any key in the set can add or remove another,
  after a fresh authenticate on that device (D504). An admin cannot add
  a key to someone's set, and cannot remove one from it. An admin's only
  power over a person is to remove the whole person (§6).
- **The ID.** The digest of the first key is kept as the person's stable
  ID. It is only a name for the set. That key has no extra power, and it
  does not need to exist later.
- **Losing the first key.** Another key in the set removes it, and
  nothing else changes: the ID, the devices and the vaults stay. If the
  first key was the only key and there is no kit, the person cannot sign
  any more and starts again as a new person.
- **Removing and re-adding a person** under the same `AccountId` creates
  a new ID with an empty set. It owns no devices and has no grants
  (P1-1).
- **Removed keys stay removed.** A removed member goes on the roster's
  retire list, the same list that removed device keys already use (dev
  `apply.rs:444–455`). No member and no replayed change can add it back.
- **Residual: a stolen, unlocked signer device** can remove the person's
  other keys and lock them out. The rules that limit this:
  - every key needs a local authenticate before each use (§3 table),
    which for a file key without a passphrase is only a confirm (Q16);
  - the set can never fall to zero keys, except when the person removes
    themselves;
  - the kit can be removed or replaced by any member (Q15). The r3 rule
    "only the kit removes the kit" made a leaked kit permanent, so it is
    dropped.
- **Residual: a hostile server picks the order.** If a stolen key and
  the person remove each other at the same time, the keeper orders the
  two removals, and a hostile server can pick the thief's order. It can
  also hold back the person's removal of a stolen key. Every client of
  the person shows each set change, and shows "your removal of *X* has
  not been applied" until its own change appears in the roster. That is
  detection, not prevention, and it matches Astra's "delayed removal"
  gate.

**Every approval key is post-quantum (kayg, r5: "just make sure that the
key is PQC").** D434 already requires this: every signature is the
composite ML-DSA-65 + Ed25519 of RFC 10073, and both halves must verify.
`crates/infraternal-sig` implements it with libcrux. It makes a 64-byte
seed, a 1,984-byte public key (1,952 + 32) and a 3,373-byte signature
(3,309 + 64) (`lib.rs:32–36`). The ML-DSA half is plain FIPS 204 ML-DSA,
signed with the context `COMPSIG-MLDSA65-Ed25519-SHA512` over the
composite message representative (`lib.rs:42–46, 213–229`). What each
place can hold:

| Storage | Can it hold ML-DSA? | Design |
| --- | --- | --- |
| **Secure Enclave** (iOS, iPadOS and macOS 26) | **Yes, directly.** CryptoKit adds `SecureEnclave.MLDSA65` and `MLDSA87`. The private key is made inside the enclave and never leaves it, and an access control (Face ID, Touch ID, passcode) gates every signature ([Apple docs](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65), [Apple platform security](https://support.apple.com/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web)). The enclave cannot hold an Ed25519 key: besides ML-DSA it holds only P-256 keys. | **Split composite.** The ML-DSA-65 half lives in the enclave. The Ed25519 half is a software key in the Keychain, marked this-device-only. The app builds the same composite message representative and asks the enclave to sign it with the same context. The result is the D434 format byte for byte, so verifiers change nothing. A forger needs the enclave and the Keychain key together. A quantum attacker who breaks Ed25519 still needs the enclave. |
| **Keychain**, a Mac without a Secure Enclave or an OS before 26 | Yes, in software (CryptoKit `MLDSA65`, or our own signer) | The whole composite seed in the Keychain, as D506 accepts for this case. |
| **File** (the CLI on a laptop or VPS) | Yes, in software | The 64-byte composite seed from `infraternal-sig`. This is what the CLI already does for D434 keys. |
| **Extension** | Yes, in wasm, today | The extension already ships `infraternal-sig` as wasm for its profile key: composite keygen and signing in 57,556 B gzip (`crates/infraternal-sig/wasm/src/lib.rs:15–23`, r8 §4.3). The approval key reuses the core, but that wasm hard-codes the profile-key context (`:45–55`), so the roster signature needs its own binding. Its size is measured and budgeted like any wasm (D511). |

**Rejected:** an ML-DSA key in software, sealed by a P-256 enclave key.
It is post-quantum only while the sealed blob stays secret, and on iOS
26 the enclave holds ML-DSA itself. **Also rejected for now:** switching
enclave clients to the composite ML-DSA-65 + ECDSA-P256, which would put
both halves in hardware. It is a second composite format that every
verifier would have to check, and D434 fixed one format (Q12).

**Apple's API is documented; interop is not proven.** `SecureEnclave.MLDSA65.PrivateKey`
takes an access control, and `signature(for:context:)` exists from iOS
and macOS 26
([Apple](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa65/privatekey/signature%28for:context:%29)).
That makes the split plausible on the wire. It does not prove that the
signature verifies under our verifier, nor that each use prompts. So
these are gates, on a real iPhone and a real Mac:

- the raw 1,984-byte public key and a 3,373-byte composite made by the
  split signer verify under the production verifier in `infraternal-sig`;
- the same signature with either half altered is refused, and with the
  wrong context (not the 30-byte `COMPSIG-MLDSA65-Ed25519-SHA512` label) is
  refused;
- two signatures in a row each ask for Face ID, Touch ID or the passcode;
- signing is randomized (`lib.rs:221–223`), so no test compares two
  signatures for equality. Every check is "verifies" or "is refused".

**D434 names libcrux and one implementation.** The enclave half is
Apple's ML-DSA, not libcrux. Even if every gate passes, using it needs
your exception to D434 (Q12).

**Cost.** No new format: the signature is D434's. The app side is about
**2–3 lane-days** for the split signer and the gates above, plus about
**1 day** for a small Swift helper so the CLI on a Mac with an enclave
can use it too (Q6). Each approval sends
3,373 bytes of signature and stores a 1,984-byte key per set member. The
roster already carries these sizes (genesis uses them). Signing time in
the enclave, and the software composite sign on a phone, are
**unmeasured**. An approval happens once per tap, not per frame, so it
is off the latency path. Measure both on an iPhone and the perf VMs
before any number is quoted.

**Passkeys are classical, so a passkey never signs a roster change
itself.** Apple Passwords, Google Password Manager and Samsung Pass make
ES256 (P-256) passkeys only. ML-DSA passkeys exist only in a few
third-party managers and a beta security key
([passkeys.dev algorithm table](https://passkeys.dev/docs/reference/credential-managers/alg-support/),
[pqc.directory](https://pqc.directory/webauthn/)). WebAuthn Level 3 and
CTAP 2.3 do not mention ML-DSA. So r3's "a passkey signs roster changes
directly" would have put a classical signature in the set, which breaks
D434. Revision 5 replaces it, and Q7 asks kayg:

- **Every passkey that has PRF and a wrap opens the same composite key**
  while the person trusts the server. That is today's JSIGNER design,
  with one wrap per passkey (D509's own salt, and D510's second passkey
  adds a second wrap). Any such passkey can approve. Losing one loses
  nothing **only if another such passkey, an installed client or the kit
  remains**. A passkey without PRF opens nothing (D505), so losing the
  only passkey with a wrap loses the key even if a passkey without PRF
  is left. That is kayg's "tie it to all of their passkeys", and the
  signature is still post-quantum. The passkey only authenticates and
  unlocks.
- **For a private person**, passkeys only sign the person in, and the
  extension uses one only to check that the user is present. Going
  private removes the passkey-opened key from the set (§5.4).
- **Not chosen:** a passkey assertion plus an ML-DSA signature as a
  hybrid. The ML-DSA half would need a key the tab holds anyway, which is
  the design above, plus a P-256 WebAuthn checker in every verifier: a
  foundational library choice, about +20–30 KB of wasm and 4–6 lane-days
  (r3). It adds nothing.
- **Where a tap happened cannot be proved (review r4 P2-1).** Native
  code builds `clientDataJSON` itself:
  - on Windows, any program passes its own client data to
    `WebAuthNAuthenticatorGetAssertion`;
  - on Apple platforms, browser-entitled apps pass an origin of their
    choice;
  - a security key signs whatever hash a USB process sends it.

  So root on the computer where the person taps can get an assertion,
  and the PRF output, that claims any origin. The design therefore never
  trusts the origin. No verifier checks a passkey assertion (r3's origin
  rule is gone). The passkey-opened key exists only while the person
  trusts the server, and the reset retires it (§5.4). A private person's
  taps only sign them in to the server, and in the extension they only
  check that someone is present. On a computer whose root is the
  company, a tap gives the company that person's server-trusting key, if
  they still have one. It gives nothing once they are private, unless
  they keep an approval key on that computer (Q14).
- **Later:** if ML-DSA passkeys (COSE `-49`) reach Apple and Google, a
  passkey could sign directly. That is a later option, not part of this
  design.

**Cost of the signer set: about 5–7 lane-days** for the format, apply
rules, vectors and UI, plus **3–5** for the enclave split signer, its
gates and the Mac CLI helper. r3's
passkey members (4–6 more, plus a library) are withdrawn, and so is
any WebAuthn checker in the native agents. r1's "about 2 days" was not
credible. Copying one key
between devices was rejected: an Enclave key cannot be exported, a
copied file multiplies one key's exposure, and it is not what kayg asked
for. Each client has its own key in the set.

**Where it lives, by person:**

- **Has the iPhone or Mac app, or the CLI:** there, as above.
- **Desktop browser only:** in the extension. It is lost with the browser
  profile, because extension storage is not synced.
- **iPhone Home Screen only, or Chrome on Android only:** nowhere private.
  This person stays server-trusting (§1.5, Q5).

**Loss, with the identity bound to the first key (review P1-1):**

- **Lose one signer device:** approve from another one in the set, and
  remove the lost one. Nothing else changes.
- **Lose every device, but kept the kit:** enter the kit **in an installed
  client only**, never in a served page. The kit holds two things: a
  composite signer seed that is a member of the set, and a vault reader
  key that every vault generation wraps to (D499's kit, extended). So it
  adds the new device's key **and** opens the vault generations wrapped to
  it. It cannot prove the one it is shown is the newest (Q18, §5 limits).
  The identity, devices and vaults stay.
- **The kit and the reset.** A reset retires the old kit, because it
  existed while the server was trusted. The reset issues a new kit, shown
  only in the installed client, and the person is told to destroy the
  old one.
- **A leaked kit, or any leaked set member.** Removing it ends its power
  to sign. It does not take back vault keys it already copied. So removing
  the kit, or any member that could read vaults, starts a new vault
  generation: future writes use new keys, wrapped only to the remaining
  readers. What was already readable stays readable to the thief.
- **Lose every device and no kit:** the identity is gone for good. That is
  the price of "an admin cannot re-key you". A surviving passkey does not
  help a private person: it opens nothing that signs. This changes D515
  for private people (Q18). The person starts as a new
  identity. Each of their devices is re-paired from its own console, and
  vaults with no surviving reader are lost. The admin can invite the
  person again but cannot hand them the old devices.

## 4. What each path keeps, changes or deletes

Effort is in rough lane-days, before reviews. r8 needed eight review
rounds and is still RED, so add review rounds to every figure.

**Common to every path** (D491 Q3, needed by r8 and Astra alike):
**device-side enforcement, about 19–25 lane-days.** This is the
device-checks plan, `docs/design/device-checks-every-open.md` on
`jd491q3-plan` `d969f326e8` (#951), slices A1–A13. It found that U12, the
signed-open design, never checks that the opener may open **this**
device: a valid opener key was enough. Its step 6b ("access") adds that
check. Earlier revisions here said 12–18 days. The plan counts U12's
unbuilt slices and the roster records too, so its figure replaces that
one. Its A4 (an incarnation, so a re-added person inherits nothing) and
A6 (refusing an admin add or re-key on a person's device) are the same
work as r6's "person rules", so that row is gone from the hybrid below.
One line of its §4 table is stale: it says the Secure Enclave cannot hold
ML-DSA. On iOS and macOS 26 it can (§3).

- Each infraternal agent checks every open (terminal, files, screen,
  resume) against the roster: the opener's device key, its person, and
  that person's grant on this device (step 6b). Same person means
  allowed, for keys of the person's **installed** clients only. Anyone
  else's key needs an explicit grant. A served tab's key needs both the
  person's own right and an installed-client delegation, and gets the
  overlap (§5.5).
- A server permit and the mesh policy can only narrow this. They become
  delivery and rate tickets, not authority.
- The mesh compiles owners from the roster, not from
  `remote_hosts.owner_id`.
- The browser peer and the extension get their roster check (D502).

- Company devices check admin-signed grants, and a person's own devices
  check that person's grants (§6). Both use the same check.

| Work | Signed web r8 | Astra | Hybrid (§5) |
| --- | --- | --- | --- |
| **JU5F** (roster, keeper, verifier) | Keep. Adds `IFR3` key classes, person key lists and a **new held-set verifier** (S5b). | Keep the verifier, pins and feed. Narrow the admin arm and add identity-by-first-key. | As Astra, with a signer set (§3). **About 5–7 days** for the signer set; the person rules are A4/A6 of the common work. The enclave split signer and the Mac CLI helper are 3–5 more. Every member is a D434 composite key, with no new library (Q7). |
| **JSIGNER r5/r6** (passkey-wrapped seed, lazy signer wasm) | Keep, plus assertions. | Remove origin-reachable signer wraps. Reuse the signing code. | Keep: for server-trusting people this **is** "every passkey opens the key" (Q7). Reuse the wasm in the extension. **About 2 days.** |
| **JSETUP r3/r4** (one-step setup) | Keep. S11 must also take the genesis offer away from A. | Keep the token and atomic finish. A trusted client creates the first signer. | Keep as is (GREEN pending build-std). Genesis is allowed from a plain tab under the honest label. The owner goes private later like anyone else. **About 1 day.** |
| **D510** (second passkey) | Keep. | Local user verification only. | Keep. Each passkey gets its own wrap of the passkey-opened key, as today (Q7). |
| **S2 signed vault creates** (#830) | Keep. | Keep. The DEK must not be origin-reachable for private people. | Keep. The go-private step rotates the DEK, and the create key follows it. **About 1 day.** |
| **New work** | S1, S2, S5a, S5b, S6, S9, S11, then S3, S7, S8; later S10, S12. | Extension UI tab, QR exact-key approval, off-server signer in apps, CLI and extension, loss flow, store listings. | Itemised below. |
| **Rough total** | **35–50 days**, plus 19–25 common. Still RED. Not re-itemised here. | **25–40 days**, plus 19–25 common. Android has no private client. | **About 73–110 days**, plus 19–25 common: **about 90–135 lane-days**, before review rounds. |

**The hybrid, itemised (review r4 §4).** Each figure is a rough guess, in
lane-days, before review rounds.

| Piece | Days |
| --- | --- |
| Signer set: format, retire list, last-key rule, epochs, vectors, UI | 5–7 |
| Enclave split signer and its gates (§3, Q12), plus the Mac CLI's Swift helper | 3–5 |
| Approval key in the apps, the CLI and the extension, with Q6's confirm and passphrase | 5–8 |
| Going private as a reset (§5.4): the two-signature record, device adoption and signed acks, the unresolved list, the competing-reset freeze, the local journal and resume, per-vault generations and re-encryption, the new kit, and the failure paths | 12–16 |
| Served-tab delegations (§5.5): the served key kind, the two-part check on every target including company devices, the approval-key-device refusal, the monotonic cut of live sessions, mesh and attach, reboot drop, "removal pending" | 4–6 |
| Extension UI tab (the full client inside the extension), with its checks of which browser features exist | 6–10 |
| D498 exact-key approval and re-confirm, binding the approval key, rights and head (§5.3) | 2–3 |
| Loss flow: the kit in an installed client, its vault reader key, rotation when a member is removed | 3–5 |
| Store listings (Chrome, Firefox, Edge) | 1 |
| Hardening kept from r8: S1 manifest 2–3, S2 entry point and headers 6–10, S6 revocation 2–3, S11 keeper unit 4–6 | 14–22 |
| S9 announcements, without pending or cancel states | 2–3 |
| Proxy names moved to a sibling name, and the DNS token scope check (Q8) | 2–4 |
| Update floor (§5.8) | 1–2 |
| Enterprise seams: owner kind at join, group grants, the join notice, the Q14 guard in every client | 5–8 |
| The monitored mark in every client: web, extension, iPhone, Mac, CLI | 3–5 |
| Adjusting the lanes in flight (JSIGNER, JSETUP, D510, S2 creates) | 4 |
| The extension wasm's roster-signature binding, measured (§3) | 1 |
| **Hybrid subtotal** | **73–110** |
| Common: the device-checks plan (#951), A1–A13 | 19–25 |
| **Total** | **92–135, about 90–135** |

There is no passkey checker in the native agents or the wasm: since r5,
no verifier checks a passkey assertion (Q7). The total has grown with
each revision:
- r1 said 25–35;
- r2 added the common work, the signer set and going private;
- r3 added the enterprise seams;
- r6 itemises the hardening and turns going private into a full reset;
- r7 takes the device-checks plan's 19–25 for the common work, adds the
  reset's acks and failure paths, served-tab grants, S9, the proxy move
  and the wasm binding, and drops the person-rules row it double-counted;
- r8 widens the served-tab row (the two-part check, the live cut, the
  reboot drop).

**A planning range for the named slices only.** Work this needs that the
#951 plan defers, and that is **not** in either figure:

- opens from the CLI and the apps (#951 A12 leaves them to U14 and U8);
- a screen right (#951 §3.4 reserves it for U9) and a files right (#951
  lists none);
- signed group membership for company grants (#951 §6 defers it);
- grant expiry: #951 has none (its OQ4). The served-tab cut here uses a
  monotonic timer from receipt and drops delegations on reboot, so it
  needs no trusted wall clock, and it is charged in the served-tab row
  above;
- device confirms for a fleet: none are needed, because offboarding uses
  acks without console visits (§6). Personal device confirms are the
  person's own time, not lane-days.

Expect the upper end.

## 5. Recommended path (hybrid)

1. **A person is their set of keys** (§3). Every change that gives
   access to a person's own devices or data needs a signature from a key
   in that person's set, over the exact keys and rights. That covers an
   add, a grant, a device key replacement, and owner or tag changes. An
   admin cannot add to or remove from anyone's set. Removing a person and
   adding them back creates a new ID with an empty set. This closes
   §1.3 (b) for personal devices. Company devices follow §6.
2. **Devices enforce access** (D491 Q3, decided 2026-12-08, not built;
   §4 common work, the device-checks plan #951 with its step 6b).
   Server permits, leases and mesh policy can only narrow. This closes
   §1.3 (a), and it comes first: until it lands, no privacy claim is made.
3. **Exact keys, moved off the server, with no short codes** (review r6
   P2-1, r7 P2-1). Every approval and every device confirm uses D498's
   one-use link: 256 random bits, the authenticated offer and the return
   anchor. Nothing is checked by comparing a short code, so D498 needs no
   amendment.
   - **Installed clients only.** The link is opened only by an installed
     client's own scanner or paste box. The device's screen says "Scan
     this with the infraternal app or extension, not the camera app",
     because a system camera that opens the link in a browser hands the
     secret to a served page (the join-link contract §1).
   - **What the link binds:** the device's machine keys, the approval key
     of the client that will act on it, the person's ID, the operation
     and the roster head each end has pinned. Both ends sign that
     transcript.
   - **The approver picks the operation, never the link.** "Add an
     installed client" and "let this browser tab open devices" (item 5)
     are separate screens, and the approver's signature names the key
     kind and the rights. A link proves its sender holds a key, not which
     software made it, so a page can show an "installed client" link. The
     add-installed-client screen therefore says "Only do this for the app,
     CLI or extension you are setting up right now."
   - **A grant to another person** names their ID. The grantor's client
     shows whether the recipient trusts the server. Neither the ID nor a
     "private" badge proves which person is really Mira; a grantor who
     needs that scans a D498 link from Mira's installed client.
4. **A person goes private by setting up their first installed client.
   Going private is a full reset** (review r4 P1, r6 P1-1, r7 P1-1). It
   is automatic, not a switch (D491: "no on/off switch").
   - Until then the person is **server-trusting** on every client. They
     keep D505, D508, D509 and D510 as built, and Settings says plainly:
     "The server's operator can see what you open in this browser. Set up
     the app, the CLI or the extension to keep it private."
   - **Where the first installed key gets approved.** The only member at
     that moment is the passkey-opened key, and a served page that opens
     it can swap the new key for root's. So the first installed client
     opens that key **itself**. No served page takes part:
     - **(a) the extension**, which can ask for the account's passkey
       itself (Chrome 122+, Firefox 150+, §2). Whether a given passkey
       returns a PRF output there is checked at that moment; without
       one, (a) is not available for that passkey;
     - **(b) the iPhone or Mac app on a hosted account**, through the
       associated-domains entitlement (§3);
     - **(c) any other installed client**, approved by one of the
       person's installed clients that is already private (item 3).
     - **None of these:** the person starts a new ID, invited by an
       admin's installed client. A self-hosted **sole owner** has no admin
       to invite them. They go private through (a), or they use D515's
       `infraternal device reset` at the server's console, which starts
       the whole deployment again. That is a different act from this
       personal reset (Q13).
   - **Words used below.** The **epoch** is the person's reset number: 0
     at first, 1 after going private, and so on. An **ack** is a receipt:
     a short message the device signs to say "I have applied this reset".
   - **The reset record.** One record, signed twice: by the old member
     (the passkey-opened key), which proves it is this person, and by the
     new key, which proves the new client holds it. Both signatures cover
     the pinned deployment (its genesis digest), the person's ID, the
     parent roster head, the new epoch, and the new members:
     - the new client's **signing key**;
     - the new client's **vault reader key**, a separate public key of
       the kind vaults already wrap to (§3, loss);
     - if the person accepts a kit (it stays optional, D499), the kit's
       signing key and the kit's vault reader key. The client makes the
       kit, shows it once, and only then signs the record. Declining the
       kit means recovery needs another installed client (Q18).

     The roster accepts one reset per person and epoch.
   - **What the reset does:**
     - the set becomes exactly the members named in the record. Every
       earlier member is retired, including the passkey-opened key
       (JSIGNER), the old kit, and any key added while the person trusted
       the server;
     - every device, grant and share the person owned before the reset is
       suspended until it is confirmed again (below);
     - a new **generation** of each vault, wrapped only to the reader
       keys in the record. The record names the generation number and
       its readers, so a substituted reader fails the signature check.
       Suspended devices get no wrap. Old ciphertext stays readable to
       whoever kept old keys; Secrets root could have read before are
       listed, and the person is told to change them;
     - the passkey-PRF wraps are deleted from the server.
   - **Confirming each device** (by hand, at the device):
     1. the person runs `infraternal device confirm` at the device's own
        console, or opens the app's About screen. The person's own access
        is the independent path: a physical console, or SSH with the
        person's own SSH key. **A terminal opened from a browser tab
        never counts**, because the server controls that tab. A headless
        device the person cannot reach this way stays unconfirmed until
        they can, or until they re-pair it. **Before it confirms, and
        before any approval key is created or imported through it, the
        device's infraternal agent ends every served-tab session on it,
        and it refuses to create or import a key while one is open**
        (item 5, r8 review P1-1). This covers keys made by the CLI and
        the apps, which go through the agent. It does not cover the
        browser extension's key, which the agent cannot see (Limits);
     2. the device shows a D498 link (item 3). It binds the device's key,
        the head it has pinned, a fresh nonce, the client's approval key
        and the digest of the reset being confirmed;
     3. the client sends the reset record and the roster records from the
        device's pinned head up to it. Any carrier works, including the
        server, because every record is signed. If the device's head is
        not an ancestor of the reset (it sits on another branch), there is
        no chain to send: the device reports **diverged** and stays
        unconfirmed until it is re-paired;
     4. before it answers, the device writes to disk the reset's digest,
        the epoch, the retired keys, and any conflict it saw. It then
        refuses retired keys and older-epoch records, ends live sessions
        and resume rights of retired keys, and drops its wraps of old
        vault generations;
     5. the device signs an **ack** naming the reset digest, the epoch and
        the nonce. If it holds a **different** reset for the same epoch, it
        signs a **conflict report** instead: a different message type
        that names both records. A conflict report is never counted as
        success. The ack can travel over any carrier, because the device
        key confirmed in step 2 signed it.
   - **What the person sees, and what it does not prove.**
     - Each client lists **the devices it knows**: those in the roster it
       was shown, plus devices in its own history and in records it got
       from the person's other clients. Under withholding it cannot
       promise to know every device any client has seen. Each is
       "confirmed" (acked) or "not yet protected: old keys still work
       there".
     - The wording is: "Only confirmed devices are protected from your old
       keys. There may be devices we were never told about." A device the
       server added and never showed to any of the person's clients is
       not on any list. Its old keys keep working there (§5, limits).
     - A device that **itself** saw two resets for the same epoch freezes
       that person: it refuses every key of the person until it is
       re-paired. Only conflicts a device actually sees freeze it. Two
       branches the server keeps apart for good are never noticed by
       either side (§5, limits).
     - Resolving a conflict, or a diverged device, is re-pairing: remove
       the device from the set and add it again from its console. No
       choice of reset rolls back unrelated records.
     - An ack is a receipt from that moment. It shows the device applied
       the reset then. It does not show its state now: restoring the
       device's state from an older backup can undo it (§5, limits).
   - **Old wraps and salts.** The server keeps every old salt and wrap it
     ever served, and can replay them to a fresh install. A passkey tap
     then opens the old key again. On every **confirmed** device that key
     authorises nothing, and it opens no vault generation made after the
     reset. Everywhere else, see the limits.
   - **A fresh install is never a reset.** A new install asks first: "new
     to infraternal" (a new ID) or "add to my account". Adding to an
     account needs a member of the set or the kit, through a D498 link. A
     passkey alone never re-enters a private person.
   - **A crash in the middle.** The client keeps a local journal: the
     reset record's bytes, each vault's generation state and each
     device's ack. It resumes from the journal and resends the same
     bytes. A vault is re-encrypted by writing the new generation in full
     and then switching to it, so a crash leaves the old or the new
     generation, never a mix. A device that crashes after writing step 4
     but before its ack sends the same ack when asked again.
   - **Other people's devices.** Grants that other people gave this
     person name the person's ID. Those devices learn the reset only when
     they apply it, and until then they still admit the old keys. The
     person's client lists such grants as "not yet protected" too, as far
     as it knows them.
5. **Served tabs after going private** (review r6 P1-2, r7 P1-2 and
   P1-3, Q19). A tab the server serves runs code root chose. For a
   private person:
   - **The tab's key is a "served" kind.** It is never a set member,
     never gets a vault wrap, never reads Secrets, never approves, never
     confirms a device. The same-person rule and company group grants
     never cover it.
   - **It needs two things at the destination, and gets the overlap:**
     the person's own right there (as owner, or through the company's
     group grant), **and** a delegation to this exact served key, signed
     by one of the person's installed clients. The delegation names the
     devices, the rights and a **length** (at most 8 hours). The device
     grants the overlap of the two, and only for devices named in both.
     This is the same on company devices: a group grant alone never opens
     anything for a served key.
   - **Served sessions and CLI or app approval keys never overlap on a device** (r8
     review P1-1). A terminal, file or screen session as a user gives the
     server that user's files, including a CLI approval key file. So:
     - a destination refuses a served key if it knows that any live member
       of the person's set lives on it (each set-member record names its
       device);
     - **locally, in both directions:** the device's infraternal agent ends
       every served-tab session on that device before an approval key is
       created or imported there, and refuses to create or import one
       while a served session is open. The CLI and the apps create keys
       only through that agent (the same local source as Q14). This does
       not depend on the destination having received the new membership
       record;
     - **the extension is not covered** (r9 review P1). An extension
       cannot reach the local agent without a native helper, which this
       design does not add, and there may be no agent on that computer at
       all. Its key sits in the browser profile, which a served session
       into the same OS account can read. So an extension key gets no
       local exclusion. The extension says, when it is set up and in its
       device details: "Don't open terminal, file or screen sessions from
       a browser tab into the computer account this browser runs in. If
       you do, whoever runs the server can use this extension's approval
       key." (§5 limits, Q19);
     - **what it cannot undo:** changes a served session made to that OS
       account earlier (a planted shell start-up file, a changed `PATH`)
       survive the cut. Using that account later for approvals, or
       reaching another signing computer from it, can give the operator
       lasting approval power (§5, limits).

     On every device the delegation screen says: "While this tab's access
     lasts, the server's operator can do anything you could do in this
     terminal, including changes that stay afterwards and anything this
     account can reach from that device. Don't later set up approvals in
     an account a browser tab has used."
   - **One use per delegation, per boot** (r8 review P1-2). Each
     delegation names **one** device and carries a nonce that device
     issued:
     - the device makes a fresh random nonce on request, keeps it only in
       memory, and forgets all of them on reboot;
     - the installed client signs the delegation over that nonce;
     - the device accepts a delegation only if it carries a nonce it
       issued in this boot and has not used. Accepting it uses the nonce
       up. That first acceptance starts the timer;
     - so the same signed delegation offered again, after expiry or after
       a reboot, is refused: its nonce is used up or unknown. No wall
       clock and no stored state are needed. After a reboot every served
       session and delegation is gone, and a new one needs a new nonce
       and a new signature from an installed client;
     - distinct delegations have their own nonces, deadlines and rights.
   - **The device enforces the length on its own clock.** The timer runs on
     a monotonic clock that keeps counting while the device sleeps
     (`CLOCK_BOOTTIME` on Linux), so 8 hours means 8 elapsed hours. At the
     end the device cuts every session it admitted under that delegation:
     terminal, attach, files, screen and mesh links. It needs no new roster
     record to do that. No wall clock is trusted.
   - **What that cannot bound.** The server can hold a delegation back and
     deliver it later, so access can start later than the person meant.
     A held nonce stays valid only until the device reboots. Access still
     lasts at most its length on each device from when that device
     accepted it. An early removal is a roster change, and the
     server can hold it back too. The client lists it per device as
     "removal pending" until that device acks it.
   - **Closing the tab does not end access**, because root may keep the
     key. The screen says "for up to 8 hours on each device, even after
     you close this tab".

   This narrows D506 ("full functionality in every client") for served
   tabs of private people. A server-trusting person's tab keeps full use
   as today. That is your call (Q19).
6. **Drop r8's grant-delay machinery** (decided, D518 and Q8: W, activation,
   cancel, holds, key classes, S10, S12). No passkey assertion is
   checked by any verifier (Q7). Keep S1, S2, S6 and S11 as hardening.
   Keep S9's announcements without pending or cancel states. The XSS case
   is handled by Q8 instead.
7. **Join keys admit company devices only** (Q9).
8. **Updates cannot be downgraded.** Each infraternal agent and app keeps
   a pinned publisher (D224 keys, already checked at
   `crates/infraternal/src/restart_binary.rs:217`) and a local version
   floor that only moves up. No server-chosen version below the floor is
   applied. No floor check was found in `infraternal` or
   `infraternal-agent`, so this is new work.
9. **Distribute independently** (Q10).
10. **Company devices and the monitoring mark** (§6).

**Gates before claiming protection.** Take Astra's list: a substituted QR,
a forged admin add, role escalation, a fake genesis, a replayed open, a
malicious page, a split view, a delayed removal. Add:

- an admin-signed `AddMachine { owner: a person }` is refused;
- an admin-signed `ReplaceMachineKey` on a person's device is refused;
- an admin-signed change to a person's signer set is refused;
- `RemovePerson` then `AddPerson` with the same account inherits no
  device and no grant;
- a server-signed permit for a key with no roster grant is refused by the
  destination device;
- an edited `remote_hosts.owner_id` gives no mesh reach;
- after going private, the passkey-opened key is no longer in the set.
  A server that replays a saved old salt and wrap to a fresh install, or
  after a reinstall, gets the old key back. That key then authorises
  nothing on any **confirmed** device, and opens no vault generation made
  after the reset;
- after the reset, a key added before it has no power on a confirmed
  device, and a device or grant from before it stays suspended until it
  is confirmed again;
- **withheld head:** the server keeps known device D on the old head. The
  client lists D "not yet protected", and the old key still opens D until
  it is confirmed;
- **omitted device:** the server adds device E on a branch no client of
  the person ever sees. No client lists E, and the old key still opens E.
  The test checks that no screen says "all your devices are protected";
- **observed sibling:** D first applies a competing reset for the same
  epoch, then is asked to confirm the person's. D signs a conflict report,
  not an ack, freezes the person, and the client shows it as a conflict,
  never as confirmed;
- **separated siblings:** two branches kept apart for good. Neither side
  freezes, and each client lists only what it confirmed;
- **diverged device:** D's head is not an ancestor of the reset. D reports
  "diverged" and stays unconfirmed; re-pairing it rolls back no unrelated
  record;
- **reconnect:** D is offline during the reset, reconnects through the
  server, and stays "not yet protected" until its own ack arrives;
- **live old session:** a terminal opened by a retired key before the
  reset ends when D applies it, and its resume right is refused;
- **crash:** killing the client at each step of the reset (record
  signed, half the vaults re-encrypted, half the devices acked) and
  restarting resumes from the journal with the same bytes, and no vault
  is left mixed. Killing D just before and just after it writes step 4
  gives either no ack or the same ack again;
- **replay after resolving:** after D is re-paired, the rejected sibling
  sent again is refused;
- **older pin restored:** restoring D's state from a backup taken before
  the reset makes the old key work again. The test records this as the
  stated limit, not as a pass;
- **readers:** a reset record with a substituted vault reader key fails
  its signatures; a client with a pin refuses a generation older than
  its pin; a clean install with only the kit opens what it is shown and
  shows the warning, and a newer generation withheld from it is not
  detected (recorded as the stated limit, not a pass);
- a suspended device receives no wrap of a new vault generation;
- the reset's first key is never approved inside a served page: a test
  page that swaps the key fails the new-key signature;
- **D498 binding:** the same device key offered with a different roster
  head, and a link with a substituted approval key, are both refused by
  the signature check;
- **served tab:**
  - a served key with a delegation but no right of its own on the target,
    and a company group member's served key with no delegation, both open
    nothing;
  - a device whose infraternal agent holds one of the person's approval
    keys (CLI or app) refuses a served key, even for the same OS user;
    the gate does not claim this for an extension key, which only gets
    the warning checked below;
  - a link kept open past the length is cut by the device with no new
    roster record; so are attach, files, screen and mesh links;
  - the device's wall clock jumping back or forward does not change the
    cut; after a reboot the delegation is gone;
  - a held-back early removal shows "removal pending" for that device;
  - **adding a signer during a live served session:** creating or
    importing a CLI or app approval key on that device ends the session
    first; with a served session open, creation is refused. The
    extension is not covered; the test checks that it shows the warning
    instead;
  - **redelivery:** the same signed delegation sent again after expiry,
    and after a restart, is refused; a suspend and resume across the
    length still cuts at 8 elapsed hours; two overlapping delegations each
    keep their own deadline and rights;
  - a fresh open after the tab closed works only within the length, on
    the named devices only;
- a retired set member cannot be added back;
- a CLI, an app or the extension asked to create a personal approval key
  on a device whose agent says "company" or "server", or in a browser
  with managed policy, refuses or warns as Q14 decides; with no local
  record at all, it warns;
- an offboarded person: company devices that have not applied the
  removal are listed for the admin as "still accepts this person";
- a join-key join shows the company-device notice before it finishes;
- the Apple split signer passes §3's gates on a real iPhone and Mac:
  the composite verifies under the production verifier, either altered
  half and a wrong context are refused, and two signatures in a row each
  ask for Face ID or the passcode;
- a set member that is not a D434 composite key is refused;
- an admin-signed "monitored" mark on a person's device is refused;
- every installed client shows the mark before it connects to a marked
  device;
- a server-offered update below the floor is refused;
- no page on the server's origin offers an extension download (a hostile
  page can still link to a fake one; Q10 says what limits that);
- the measured size of the extension's roster-signing wasm is in the
  transfer budget.

Capture traffic with marker strings. Measure the prompts per add and the
open latency against dev, on the perf VMs and on mac01 and an iPhone.

### Limits: what this does not protect

These are stated, not fixed. Each one would need a large new mechanism,
and each such mechanism opens new holes. The product says each of them
in plain words where it matters, and they are owner decisions (Q13,
Q19).

- **Devices the server never showed you.** The server can add a device
  under your old keys on a branch none of your clients sees. No receipt
  can reveal it, and your old keys keep working there. Only devices
  confirmed after the reset are protected (D498 records the same
  withholding limit, `DECISIONS.md:7672–7676`).
- **Two histories kept apart for good.** If the server shows one branch
  to your clients and another to some devices, and never mixes them,
  nobody sees a conflict. Freezing happens only where a device itself
  sees two resets.
- **Other people's devices.** A grant someone gave you is checked by
  their device. It learns of your reset only when it applies it.
- **What already happened.** A reset cannot undo changes made earlier
  through a shell, a file session or a screen session: planted files,
  added SSH keys, changed settings. Only the person can check those.
- **A device's state restored from an old backup.** That device forgets
  the reset. An ack proves the device applied it then, not now.
- **Served-tab sessions.** While a served tab's access lasts, the
  operator can do anything the person could do in that session, and the
  changes stay. The rule that served sessions and approval keys never
  overlap on a device protects keys the infraternal agent makes after the
  cut (CLI and app keys), not the browser extension's key and not the
  person's other files or credentials there. Changes made to that account before
  the cut survive, so an account a served tab has used can later leak an
  approval key made in it.
- **Late delivery.** The server can deliver a served-tab delegation late
  (until the device reboots) or hold back an early removal. The length
  bounds each device's window; the start is the server's choice.
- **No client can prove its Secrets are the newest** (r8 review P2, r9
  review P2). A pin is a **lower bound**: a client that has one rejects
  any vault generation older than it, but it cannot see a newer one the
  server withholds. That holds for a clean install (no pin at all) and
  for a surviving client with a pin alike. If another client removed a
  reader and rotated to a newer generation, and the server hides it,
  every client still shown the old one may write to it, and so to the
  removed reader. Peers agreeing only shows they were shown the same
  view. The clients therefore say, after a kit restore: "Restored from
  your recovery kit. We can't confirm these are your newest Secrets: the
  server could be showing an older copy." and, on any client, after
  removing a reader: "Removed. Until each of your other devices shows
  this change, they may still write Secrets that the removed key can
  read." A peer's agreement does not remove either warning.
- **Extension keys and served sessions.** No rule stops a served-tab
  session from reading the extension's approval key from the browser
  profile of the same OS account (§5.5). The extension warns; it cannot
  enforce.
- **A grant to a server-trusting person** gives the operator that
  person's access too. The grant screen says so (§5.3).
- **Served pages and the monitoring mark.** A served page shows what the
  server wants, so it cannot be relied on to show the mark (§6). Only
  installed clients are.
- **Downloads.** Removing the official download route stops the server
  serving the extension through the product. A hostile server can still
  host any bytes it likes and link to them (Q10).
- **Join keys and backdating.** D498 records that the keeper inside the
  server can backdate claims past a key's expiry
  (`DECISIONS.md:7705–7708`). Join-key limits (Q9) hold only against an
  honest keeper.
- **Copied key files.** A key file copied off its device is not seen by
  any rule here. Removing that member from the set is the only fix.
- **A tricked approver.** A page can show a link that looks like an
  installed client's. If the person approves it on the "add an installed
  client" screen, the server holds a full member. The screen warns; it
  cannot detect it.

## 6. The enterprise pass

kayg asked whether this works for "a company [that] needs its employees
to have access to al ldevices". It does, if the roster tells company
devices and personal devices apart. Only the seams below go in this AGPL
repository. Enterprise features (recording, escrow, longer audit) live
in `kayg/infraternal-enterprise` (D277). The core must never depend on
them, and must not block them.

**Two kinds of owner.** Every device record names one owner:

- **A person.** Only keys in that person's set grant access to the
  device, re-key it or change its owner. Admins can remove it, but cannot
  add access to it.
- **The company** (the deployment). Admins sign its grants, under the
  existing D491 Q4 rule ("Admin device signs, silently"). In a browser, an
  admin authenticates first (D491 as amended 2026-12-12). The person
  whose laptop it is does not sign.
  - Company servers and VMs join this way, by join key (Q9).
  - **The server's own computer is a company device** (#951 A5, D512).
    So Q14's rule for company devices applies to it.
  - A company laptop handed to an employee is a company device
    "assigned to" that person. Its device key can be granted company
    access by an admin. That device key is not in the person's signer
    set. But if the person also creates a personal approval key on that
    laptop, for example by running the CLI there, the company's admins
    are root over it and can act as the person (review r4 P2-2, Q14).
  - **Owner kind at join.** Join time is the only point where a device's
    owner kind is set: removed keys are retired and cannot rejoin under
    another owner (dev `apply.rs:444–455`). So the device itself shows,
    before a join-key join finishes, "This becomes a company device. Its
    admins can open it, and sessions may be recorded." It keeps showing
    its owner kind locally. A person told to run a join key on a personal
    laptop sees the warning first.

**Access to all company devices.** An admin signs a grant such as "group
Engineering may open terminals on every company device tagged prod". The
grant names people by their ID, never by a key. When an employee adds a
new laptop to their own set, it reaches company devices with no admin
step, because the grant follows the person. Each company device's
infraternal agent checks the grant itself (D491 Q3). This needs one new
record, the admin-signed group grant over company devices. Tags and roles
already exist (`SetHostTags`).

**What an admin can and cannot see.**

| | Company device | A person's own device |
| --- | --- | --- |
| Who grants access | An admin | Only the person |
| Root on the device | The company, which installed it | The person |
| Terminals and screens | Visible to whoever the admin grants. The company is root there, so it can always see what happens on the device. The mark (below) declares recording; it cannot prove its absence. | Not by any roster grant or server permit, on devices the person confirmed from installed clients. Not covered: served-tab sessions the person delegates (Q19) and devices hidden from the person (§5 limits). |
| Personal vault | No roster grant ever gives the company a wrap. But plaintext the person opens **on** a company device or in a company-managed browser is visible to the company. | No wrap to the admin or the server. A restore from the kit alone may show an older copy (§5 limits). |
| Company vaults | Group keys per member (D150). Escrow is an opt-in enterprise policy (D150, D151), shown on the vault. | Same |
| Metadata | What the server sees anyway (D491 §Q1) | The same, no more |

**May a company see traffic on its own devices?** Yes, on company devices
only. The product declares it openly; it cannot stop a company from
recording without declaring it, because the company is root there.

- An admin signs a **"monitored"** mark on a company device. It can carry
  "sessions are recorded" or "an admin can join sessions".
- Every installed client shows the mark before it connects. The
  terminal and screen keep showing it while the session is open.
  Installed clients refuse to hide it. A served page cannot be relied on
  to show it (§5 limits).
- The roster refuses the mark on a person's own device.
- Recording itself is enterprise code (the session-recording line,
  `DECISIONS.md:2470`). The core carries only the mark, the display and
  the refusal.
- This is honest because the company already has root on its own device
  and could read its terminals anyway. The mark describes **declared**
  recording only. It turns the company's stated practice into something
  people see. It cannot prove that an unmarked company device records
  nothing, and the copy says so: "This is a company device. Its owner can
  see what you do here." on every company device, marked or not.

**Offboarding.** An admin removes the person. Removal only takes access
away, so it needs no consent from the person.

- Each company device refuses the person's keys, served keys included,
  **as soon as it applies the removal**. The server can delay that, as it
  can any record, so the admin's installed client asks each company
  device it knows for a signed ack of the removal and lists the ones that
  have not answered: "still accepts this person". This needs **no console
  visits**: the admin trusts the company's own device records, and the
  ack is signed by the device key the roster lists. The limit is the
  same as for a reset: a company device the server never showed the
  admin is not on the list. Company laptops assigned to the
  person stay company devices. The admin re-assigns or wipes them.
- **The person's own devices.** The admin may remove them from the
  deployment (D-M3's "also remove their devices", unticked by default).
  The admin can never take them over, because a re-add starts an empty
  set (Q3).
- **Company vaults** rotate their group keys for future writes. What the
  person already read cannot be recalled.
- **The personal vault stays the person's.** D513 ("delete vault files
  on role removal") applies to **every** device that loses the Secrets
  role for this person, company devices and the server alike. It does
  not reach copies on the person's own devices.
- **Data the person held on company devices** is reached through the
  devices themselves, or through escrow if the company turned it on.

**A company that wants no personal devices** sets a deployment policy:
"only company devices may join". This narrows, so it fits the core rule.
An employee then has only company devices and company-assigned keys, and
the admin manages all of them openly. Admins approve every device and
grant; employees approve nothing, because they hold no personal set
member. Such a company also needs a
managed browser or OIDC-only sign-in. In that setup the extension in the
managed browser is a **company** client: it holds a company-granted key,
not a personal approval key (Q14), and nobody in it is private from the
company. That is the policy's point. The core supports this as policy,
and the enterprise repository can add bulk tools.

**Effect on each decision:** the last line of every question in §7.

## 7. Decisions for kayg

Each question has a recommended answer, what it means for you, the
trade-off, and the effect on a company. The decided halves of Q8 (D518)
and Q10 (D519) are marked; each keeps one open part. Q2, Q3 and Q4 are
decided by D520 and D491 Q3; only their open parts are asked. Q1 and Q5
stay open, as kayg asked. Q13 and Q19 each say what you are agreeing to,
from §5's limits.

**Q1. Can a plain browser tab, served by the server, be private from the
server's admin?** *(kayg: "Decide after revision".)*
**Recommended: No, and say so in the product.**
*For you:* the browser stays a full client while you trust the server.
Private use needs the app, the CLI or the extension. After that, a plain
tab gets only short delegations, and the operator can use them, with
lasting effects, while they last (Q19).
*Trade-off:* honest. iPhone web-only and Android people get no private
option until an app exists.
*Company:* managed Chrome can force-install the extension
(`ExtensionInstallForcelist`, README). In a managed browser the
extension is a **company** client (Q14): it gives the employee
company-granted access, not privacy from the company. Employees are
private from the company only on their own devices (§6).

**Q2. May an admin add, re-key or grant access to someone else's own
device without that person?** **Person's own devices: DECIDED (D520,
"No admin adds or grants on someone else's devices").** **Still open
(D520 "Also open"): may admins grant on company-owned devices?**
**Recommended for the open part: yes, company devices are the
company's.**
*For you:* closes the holes in today's roster (§1.3 (b)) without
blocking company IT.
*Trade-off:* an admin cannot fix a person's own device directly. Each
device's owner kind must be right when it joins, and moving a device
from a person to the company needs the person's signature.
*Company:* admins grant employees access to every company device with
one group grant. Employees never have to approve it.

**Q3. What is a person?** **DECIDED (D520): "A person is their set of
keys."** What follows is how this design fills that in, not a new
question. A person's set holds each app, CLI and
extension they approve with, plus, only until they go private, one key
that each of their passkeys with PRF opens (Q7), and optionally the
kit. Each is a post-quantum
D434 key. Any of these keys can add or remove the others. An admin can do neither. The
first key's digest is kept only as a stable ID.
*For you:* losing any one key, the first included, is "remove it from
another one". No admin can take over a person by swapping their key.
A hostile server still can for a server-trusting person, and against
a private person it is limited only as §5's limits say.
*Trade-off:* a person who loses every key and has no kit cannot be
rescued and starts again (Q18). A stolen, unlocked signer device could
lock the person out, which the authenticate-per-use and kit rules limit.
And if a thief and the person remove each other at once, the keeper
picks the order, so a hostile server can let the thief win. Every
client shows "your removal of *X* has not been applied" until it is, so
that is seen, not prevented (§3).
*Company:* a locked-out employee is re-invited as a new person. Admins
re-grant company devices with one group grant, so the company loses
nothing. Only the employee's personal data needs their kit.

**Q4. Devices check every open (D491 Q3).** **DECIDED (D491 Q3,
2026-12-08, `DECISIONS.md:7368–7371`, restated in D520 "Devices
decide").** It is not built. **Still open: the order.**
**Recommended: build it first, before any privacy claim.** Server permits, leases and mesh policy
become narrowing only.
*For you:* this is the change that actually stops the server. Without it
nothing else here matters.
*Trade-off:* about 19–25 lane-days, and every open path is rewritten.
The plan is `docs/design/device-checks-every-open.md` (#951,
`d969f326e8`). It adds step 6b, "may this opener open **this**
device", which U12 lacked.
*Company:* the same check covers admin-signed grants on company devices,
so company access also stops depending on the server's database.

**Q5. When does a person become private?** *(kayg: "Decide after
revision".)*
**Recommended: automatically, at their first app, CLI or extension, and
going private is a full reset (§5.4, Q13).** Before it, the person trusts
the server on every client, and the product says so.
*For you:* no switch (D491). Browser-only people keep today's
convenience. Anyone who goes private is protected on the installed
clients they use and the devices they confirm, within §5's limits.
*Trade-off:* the reset is real work for the person. Every device from
before must be confirmed again at its own console, every grant again
from an installed client, and every vault is re-encrypted. Only
confirmed devices are protected, and devices the server never showed
are not (§5, limits). A plain tab then gets only short delegations
(Q19). For private people, D505 (a new browser with only
the passkey) and D508's tab signer end, and a new browser is approved
from an installed client. Other answers: a per-account switch, which
D491 rejects; private for everyone, which leaves browser-only people
with no way to add a device.
*Company:* a company can require the private tier with a deployment
policy ("an installed client is required"), because that only narrows.
Company devices are not affected: admins grant them either way.

**Q6. What does "authenticate" mean on a client that holds an approval
key?** Split in two, because D521 left both parts open.

**Q6a. On a Mac without a Secure Enclave, or before macOS 26: Keychain or
file?**
**Recommended: the Keychain, without a hardware wrap,** as D506 already
says, for the app and the CLI alike. Each client still has **its own**
key, as its own Keychain item (§3). The CLI on a Mac **with** an enclave
uses the enclave through a small Swift helper (§3), so "automatic Enclave
where available" holds for the CLI too. Plain files are for Linux,
Windows and VPSes.
*For you:* one storage rule per computer, whichever client you use there.
*Trade-off:* a Keychain item without a hardware wrap is exposed like a
file key. Its only extra is the login-password prompt the Keychain may
add, which is honest UI, not protection: a copied key skips it. The
other answer, a plain file on every Mac, is simpler and loses that
prompt.
*Company:* managed Macs on 26 with an enclave get the hardware key
automatically.

**Q6b. Is a passphrase on a file key optional?**
**Recommended: optional, off by default.** With a Secure Enclave key,
authenticate is Face ID, Touch ID or the passcode on every approval.
With a file key, the exact change is shown and the person confirms it;
if they set the passphrase, they also type it. The extension's key is
exposed like a file key to anyone who can read the browser profile, and
it asks for the passkey only to check presence.
*For you:* every client approves, including the CLI on a VPS, and it
works for self-hosted addresses, where the apps cannot use your passkey
(§3).
*Trade-off:* the Enclave proves that someone unlocked this phone. A file
key without a passphrase proves only that someone could read the file:
root on that computer, a backup or a stolen disk can approve as you. The
passphrase stops a copied file but not a running root. Other answers: a
required passphrase, which breaks scripts and adds friction; an OS
keyring, which Linux servers usually lack; a security key or TPM later.
The D504 change this needs is Q16.
*Company:* the company can require the passphrase through a deployment
policy, which only narrows. An honest CLI honours it, but nothing can
prove a key file was sealed. OIDC can sign employees in, but it cannot be
the private authenticate, because the server sees it.

**Q7. How do passkeys count, now that every approval key must be
post-quantum?** *(kayg: "why not tie it to all of their passkeys" and
"just make sure that the key is PQC".)*
**Recommended: every passkey that supports PRF and has a wrap opens the
person's composite key, and only until the person goes private; a passkey never
signs a roster change itself.** Passkeys today are classical
(ES256). Apple and Google offer no ML-DSA passkeys.
*For you:* before you go private, any of your passkeys that can unlock
the key (PRF and a wrap) can approve. Losing one loses nothing only if
another such passkey, an installed client or the kit remains; a passkey
without PRF does not count. After you go private, no passkey approves
anything. Every signature stays post-quantum
(D434). There is no new library. This is today's JSIGNER design.
*Trade-off:* it works only while you trust the server, because the
passkey-opened key can be reached by the server's page. Once you go
private (Q5), passkeys only sign you in. A passkey **without PRF**
cannot open the wrap at all: D505 already sends that person to a trusted
device, and for a private person that is an installed client by D498
link; with none but a kit, the kit; with neither, a new ID (Q18). The other answer, a passkey signature
plus an ML-DSA signature, needs a P-256 checker library in every device
(a foundational choice for you, about +20–30 KB of wasm and 4–6 days)
and adds no safety.
*Company:* company-issued security keys work the same way as passkeys.
They unlock the employee's key and never sign alone. A tap on a company
laptop can be steered by the company's root (§3), which matters only
while the employee still trusts the server (Q17).

**Q8. The waiting-and-cancel steps, and where proxied apps live.**
- **DECIDED (D518, kayg 2026-12-12: "Drop it (Recommended)"):** drop the
  wait, cancel and activation steps for new grants. That removes the
  design that failed eight reviews, and about 15–20 days of work.
- **Still open: should proxied apps move to a sibling name by
  default?** **Recommended: yes.**

*For you:* an XSS bug in a proxied app then runs outside the account's
name, so it cannot use the account's passkey or reach the vault.
*Trade-off:* a cancel window would have caught an XSS-made grant for a
server-trusting person. Moving names closes the cause instead. It
changes the proxy's default layout, and it holds only if the proxy's DNS
token is limited to the sibling zone, or to a delegated
`_acme-challenge` there. With a wider token, root on a proxy device can
still mint a certificate for `x.<account name>` (REVIEW-8 P1-1). Setup
checks the token's scope where the DNS provider shows it. Where it
cannot, it says "this proxy's DNS access is wider than it needs; the
separation is not proven", and the claim is not made.
*Company:* companies usually publish internal apps on their own names
already. The sibling default matches that.

**Q9. What may a join key admit?**
**Recommended: only company devices, at most 10 uses and 24 hours.**
This **changes D498**, which keeps unlimited uses and no hard expiry as
allowed options (D370). And while the keeper sits in the server, a
hostile server can backdate claims past the expiry (D498's own stated
residual, §5 limits), so the 24 hours hold only against an honest
keeper.
Admin-signed group grants then apply to them automatically. A join key
never adds a person's device or a personal grant.
*For you:* fleet setup (D449) keeps working.
*Trade-off:* until Q4 is built, a server-admitted device plus a
server-signed permit is a real path, so this rule alone protects
nothing.
*Company:* this is how a company joins hundreds of VMs. Whoever steals a
key can add company devices. Those devices can reach nothing a grant
does not give them, but they are **reached**: a fake device tagged
"prod" by the key's tags is opened and typed into by engineers whose
group grant covers "prod". So every client announces "new company device
*X* joined by join key *K*", keys carry the fewest tags they need, and
a device that joins by key gets no tag that an existing grant targets
unless the admin set that tag on the key on purpose.

**Q10. Where the extension comes from.**
- **DECIDED (D519, kayg 2026-12-12: "Stores + infraternal.com only
  (Recommended)"):** the browser stores and `infraternal.com` only. The
  server's `/downloads/` copy is removed.
- **Still open: a private or an unlisted Chrome listing?**
  **Recommended: unlisted.** D427's private listing reaches testers
  only, so unmanaged Chrome could not install it (§2).

*For you:* the product no longer offers a server-served extension. A
hostile server can still host any bytes and link to them (§5 limits).
*Trade-off:* a hostile page can still **link** to a fake extension in a
store or elsewhere. Only the product's own words limit that: every
client and `infraternal.com` say "install the extension only from
infraternal.com", and the extension shows the publisher. Also Web Store
review, and losing "every server offers its own build" (#784).
*Company:* managed browsers can still force-install the company's
chosen build by policy. That is the company's own choice for its own
browsers.

**Q11. May a company see traffic on its own devices?** *(New, from the
enterprise pass.)*
**Recommended: yes, on company devices only, through an admin-signed
"monitored" mark that every installed client shows before connecting.**
A served page shows what the server wants, so it cannot be relied on to
show the mark. The roster
refuses the mark on a person's own device. Recording lives in the
enterprise repository.
*For you:* companies get what they need. "The admin cannot see your
traffic" holds only for installed clients talking to devices you own
and have confirmed, within §5's limits. It does not cover served-tab
sessions (Q19), a company device or a managed browser, or a grant you
give to someone who still trusts the server (the operator gets that
person's access too, and the grant screen says so).
*Trade-off:* the mark declares recording; it cannot prove an unmarked
company device records nothing. So every company device also says "Its
owner can see what you do here", marked or not (§6). The copy needs
care (TASTE review).
*Company:* the core supports declared compliance recording and offers no
hidden mode. It cannot stop a company recording undeclared on its own
devices.

**Q12. On Apple devices: the split signer, and an exception to D434.**
*(New in r5; the D434 part is new in r7.)*
**Recommended:**
- the ML-DSA-65 half lives in the enclave (iOS and macOS 26 support this
  directly) and the Ed25519 half in the Keychain, this device only. The
  signature is the same D434 composite everywhere;
- both halves in the enclave: **no, for now**;
- and, because D434 names libcrux and one implementation, **grant an
  exception** for Apple's enclave ML-DSA as the signer of that half, on
  the condition that §3's gates pass on a real iPhone and Mac.

*For you:* the post-quantum half is in hardware and gated by Face ID,
and verifiers change nothing. Verifying stays libcrux everywhere.
*Trade-off:* the classical half is in software; a forger still needs the
enclave too, so this loses little. Apple's context API is documented but
interop is unverified until the gates run. If they fail, the fallback is
the Keychain composite of Q6a. The other answer, a second composite with
ECDSA-P256 (both halves in hardware), means every verifier checks two
formats and D434 changes. That library and format choice is yours.
*Company:* the same. Managed iPhones on iOS 26 get it automatically.
Older OS versions fall back to the Keychain, and the device's details
say so.

**Q13. How does a person go private safely, and what may we claim?**
*(New in r6; rewritten in r7 and r8, reviews r6 and r7 P1-1.)*
**Recommended: a full reset, done by the first installed client itself,
with a receipt from each device the person confirms (§5.4). Claim only
what the receipts show.**
- The extension, or the app on a hosted account, opens the old key with
  the passkey, without any served page. Otherwise another of the
  person's installed clients approves the new one by D498 link. With
  none, the person starts a new ID. A self-hosted sole owner goes
  private through the extension, or starts the whole deployment again
  with D515's `infraternal device reset` at the server's console, which
  is a separate act.
- One reset record for the next reset number (the epoch), signed by the
  old key and the new key. It names the new signing key, its vault
  reader key and, if the person takes one, the new kit's keys.
- The person confirms each device at its own console. The device then
  signs a receipt (an ack), or a conflict report if it saw a second
  reset.
- Every vault gets a new generation, wrapped only to the readers in the
  record.

*For you:* each confirmed device's receipt means "this device rejected
your old roster keys when it sent its receipt". It says nothing about
devices you were not shown, or about changes made earlier through a
shell.
*What you are agreeing to (§5, limits):*
- the screen says "Only confirmed devices are protected from your old
  keys. There may be devices we were never told about." A device the
  server hid keeps accepting your old keys, and two histories the server
  keeps apart are never noticed;
- a reset does not undo what was done before through a shell, and a
  device restored from an old backup forgets it;
- a device you cannot reach by console or your own SSH stays
  unprotected until you can, or until you re-pair it.

*Trade-off:* real work for the person: a visit to each device's console,
and changing Secrets root could have read. The other answer, a promise
that every device is covered, would need a way to see devices the
server hides. No simple design has that, and claiming it would mislead.
*Company:* in a managed browser the extension is a company client (Q14),
so an employee is private only on their own devices. Company devices
need no reset: admins grant them either way.

**Q14. May a personal approval key live on a computer someone else is
root on?** *(New in r6; rewritten in r7 and r8.)* This covers a company
laptop, a company-managed browser and the server's computer.
**Recommended: an accidental-use guard in every client, not a
guarantee.** It needs an exception to D521 ("every client holds a
full-power approval key"): company clients hold none.
- **The local source.** The infraternal agent's own join record on that
  computer, written at join and owned by root: its owner kind. The
  server cannot edit it. The CLI and the apps read it locally.
- **Company devices refuse.** The server's own computer is a company
  device (#951 A5, D512), so it refuses too: a key there is readable by
  exactly the operator this design protects against. There is no
  exception for a sole owner; a sole owner approves from their phone,
  laptop or extension elsewhere.
- **The extension:** in a browser with managed policy (an enterprise
  policy for the browser or the extension), it is a company client and
  makes no personal approval key.
- **Unknown state** (no agent, no record, a record it cannot read):
  warn, and the device details say "approval key on a computer of
  unknown ownership".
- **Owner change:** a device moves from company to a person, or back,
  only by leaving and joining again with a new key. Approval keys on it
  are removed from the person's set at that moment.

*For you:* an honest client stops you from putting your key where an
admin is root by mistake.
*Trade-off:* it catches mistakes, not lies. A second OS account, or an
admin who installs the agent as a "person" device, is not caught. The
goal (the admin cannot see your traffic) holds for computers you
control. The other answer is a warning everywhere instead of refusals,
which is simpler but easier to click through.
*Company:* employees with personal devices approve from those. Under the
company-only policy (§6), employees hold no personal key at all, and
admins approve every device and grant. Company laptops and managed
browsers hold only company-granted keys.

**Q15. Who may remove a leaked recovery kit?** *(New in r6, review r4
P2-3.)*
**Recommended: any key in the person's set, after a fresh authenticate.
Setup then offers a new kit.**
*For you:* a photographed kit can be revoked from your phone.
*Trade-off:* a thief with your unlocked phone can also remove the kit,
and then the kit cannot rescue you. Keeping "only the kit removes the
kit" makes a leaked kit permanent, which is worse.
*Company:* the same, for employees' personal kits.

**Q16. Amend D504 for keys that are not in hardware?** *(New in r6,
review r4 P2-4; widened in r7, made consistent in r8.)*
D504 says adding a device "always needs the person to authenticate".
Three kinds of key are software keys:
- a file key: the client shows the exact change and asks for a confirm,
  plus the passphrase if one is set;
- a Keychain key without hardware (Q6a): the same, plus any Keychain
  password prompt;
- the extension's key, also on Macs that have an enclave (an extension
  cannot use it): the extension asks for the account passkey to check
  that someone is present.

Those prompts are honest UI. Anyone who copies the key, or runs code as
that user, can sign without them.
**Recommended: amend D504 to say: "Where the approval key is a software
key (a file, a Keychain item without hardware, or an extension key), the
client's prompt counts as authenticating. It does not bind the key:
whoever can read the key, or run code as that user there, can approve.
The device details say which kind of key it holds."**
*For you:* this records what "Enclave or a file" (your answer) means, so
it isn't hidden.
*Trade-off:* honest, but weaker than D504 meant. The other answer is to
require a passphrase on every software key, which keeps D504 closer to
its words, still does not stop a running root, and breaks unattended
scripts.
*Company:* a company can require the passphrase by policy (Q6b).

**Q17. Do passkey taps on company devices count?** *(New in r6, review
r4 P2-1.)*
**Recommended: a passkey tap never directly signs a roster change
(Q7). It can only open the server-trusting key, which does. Say plainly
in the company copy: "On a company computer, the company can see what
you do there. Keep your approval keys on your own devices."**
*For you:* no rule to build. Since r5 the design does not rely on where
a tap happened.
*Trade-off:* a server-trusting person who taps on a company laptop gives
that company their passkey-opened key. Going private (Q13) ends that.
*Company:* honest by default, and Q14 guards the part that matters.

**Q18. Recovery for private people: D515, D505 and the kit.** *(New in
r7, made exact in r8.)*
D515 lets a non-admin with a surviving passkey recover on a new device.
D505 sends a passkey without PRF to a trusted device. For a private
person a passkey opens nothing that signs. This question amends D515
for private people only. D515's server-console `infraternal device
reset` stays as it is; it is a different act.
**Recommended:**
- **Another installed client survives:** it approves the new one by D498
  link. Its pin gives the new client a lower bound: nothing older than
  what that client has seen. It cannot prove there is nothing newer.
- **No installed client, but the kit:** enter the kit in a new installed
  client. The kit's signing key is a set member (named in the reset
  record), so it adds the new client. Its vault reader key opens every
  generation wrapped to it. **Stated limit:** a clean install with only
  the kit cannot prove the generation it is shown is the newest; the
  server can show an older one the kit also opens (§5, limits). The
  client says: "Restored from your recovery kit. We can't confirm these
  are your newest Secrets: the server could be showing an older copy.
  Before you rely on them or add new ones, confirm one of your devices or
  open another of your installed clients." The warning stays even when
  other clients agree, because they may have been shown the same old
  copy; a write on stale history may be wrapped to a reader that was
  later removed (§5 limits).
- **Neither:** the person starts a new ID. Their personal vaults are
  lost. Company vaults and company devices are re-granted by an admin.
- **The kit stays optional (D499).** Declining it at the reset means
  only another installed client can rescue you, and the client says so.
- **Removing any member that could read vaults** (a leaked kit, a lost
  laptop) starts a new vault generation for future writes. What was
  already read cannot be taken back.
- **A passkey without PRF (D505):** it cannot open the old key, so such a
  person goes private through (c) or a new ID, and recovers as above.

*For you:* "the admin cannot re-key you" means the admin also cannot
rescue you. Keep two installed clients or a kit.
*Trade-off:* real data loss for a private person who loses everything
and kept no kit. The other answer, an admin-held recovery, is escrow,
and that breaks the goal.
*Company:* company data is unaffected. Escrow stays an opt-in
enterprise policy for company vaults only (D150, D151).

**Q19. What may a served browser tab do for a private person?** *(New in
r7; rewritten in r8, review r7 P1-2 and P1-3.)*
**Recommended: short, explicit, one-use delegations only, never to a
device known to hold one of your approval keys (§5.5).**
- The tab's key is a separate "served" kind: never in the set, no vault
  wrap, no Secrets, no approving, no confirming.
- To open anything it needs both your own right on that device (as owner
  or by company group grant) and a delegation from one of your installed
  clients naming the devices, the rights and a length of at most 8
  hours. The device grants the overlap. Company devices follow the same
  rule.
- Each delegation names one device and a nonce that device issued in
  this boot. The device accepts it once; a replay after expiry or a
  reboot is refused.
- Each device cuts every session under the delegation when the length
  runs out on its own monotonic clock (counting sleep), and forgets
  everything on reboot.
- A device known to hold any of your approval keys refuses a served key.
  On any device, creating or importing a CLI or app approval key first
  ends every served session there, and is refused while one is open.
  The extension's key is not covered: it only warns (§5.5).

*What you are agreeing to:* the screen says "For up to 8 hours on each
device, even after you close this tab, the server's operator can do
anything you could do in this terminal, including changes that stay
afterwards and anything this account can reach from that device." The
server can also deliver the delegation late, or hold back an early end
(§5, limits). And a served session into the computer account your
browser runs in can read the extension's approval key; the extension
says "Don't open terminal, file or screen sessions from a browser tab
into the computer account this browser runs in."
*For you:* a quick terminal from any browser still works, with a
bounded, stated cost. Approval keys made on that device after the cut
are out of the session's reach. Changes the session made to the account
before then are not undone, so don't set up approvals in an account a
tab has used.
*Trade-off:* it narrows D506 ("full functionality in every client") for
served tabs of private people. Server-trusting people keep a full tab.
Other answers:
- **no served-tab sessions at all for private people.** This is the
  simplest and safest, and the loudest D506 narrowing. It also removes
  the cost above that a tab-used account can later leak an approval key
  made in it;
- **allow devices that hold an approval key too, with the warning "a
  served-tab terminal to a device that holds your approval key hands
  that key to the server".** One click then gives the operator a
  lasting member key.
- a session-only grant, ended when the tab's connection ends. Root can
  keep that connection open, so it is not safer.
*Company:* a company group grant alone never opens anything for a
served key. Employees who want browser access to company devices
delegate it from an installed client, like everyone else.

## 8. Not checked here

- Safari: whether WebAuthn works from extension pages, on macOS or iOS.
- Whether extensions run in iOS Home Screen apps (device test, r8 S3).
- Firefox for Android: WebAuthn from an extension page.
- How long an enclave ML-DSA-65 signature takes, and the software
  composite sign on an iPhone and the perf VMs (unmeasured).
- Which macOS versions the Mac app supports, and so how many Macs fall
  back to the Keychain.
- Whether Apple's enclave ML-DSA signature verifies under the production
  verifier, refuses altered halves and a wrong context, and prompts on
  each use (§3 gates). The API is documented; interop is not proven.
- How a device's `infraternal device confirm` link reaches a client that
  has no camera and no shared clipboard with it (a headless VPS and a
  phone: typing the link is the fallback; its length is not yet set).
- Whether a given passkey returns a PRF output when the extension asks
  for it (MDN supports the host-permission claim, not PRF per
  credential). Checked at the moment of going private (§5.4 (a)).
- No code was built or run. All estimates are rough.
