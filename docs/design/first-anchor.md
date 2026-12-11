# First roster anchor for browsers and the extension (#897, #801)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Plan r2, 2026-12-11, base 9a694c8979 (answers Neon r1). Design only; kayg decides every **M** item.
Decisions: D422, D434, D449, D491, D498, D500–D503. Inputs: the tab-pin audit and its Neon check
(`JU5-ROLES/evidence/tab-pin-audit*.md`), JNO-SRV-TERM plan r5 §4, `extension-auth.md`
Appendices B and C, the presets amendment (`jsec-presets-r24` @ 620a36b2f0, under review, not
copied here), `contracts/join-link.md` r7.

**Plain words.** A browser checks a device's key against the passkey-signed roster, starting from
an anchor (deployment, genesis digest, highest generation seen). No real browser can get its first
anchor today: pin codes are console-only, and the sealed copy only re-seals an anchor a browser
already has. Once #893 S7 makes terminals roster-only, every real browser shows "This browser
can't confirm {device} is yours yet" until this lands.

## 1. Options for the first anchor

An anchor holds no secret. What must be protected is its **authenticity**: a server that picks a
browser's genesis owns every terminal that browser opens.

| | (a) Link from an anchored app, CLI or extension | (b) Join link as frozen | (c) Extension hands its anchor to its own tabs | (d) Sealed copy (JPIN A, today) |
|---|---|---|---|---|
| Steps | tab draws `s`, shows QR/link; app scans (or CLI reads the pasted link); approver posts record + HMAC tag; tab verifies roster from genesis | host `up` flow | extension holds an anchor (§3); its bridge gives it to a tab of the same profile | at sign-in the tab unseals the copy kept in `wraps` |
| Taps | tab 1 ("Set up this browser"), app 1 (Scan) + aim; CLI: 1 copy + 1 paste | n/a | 0 | 0 |
| Latency | human scan ~3–10 s (estimate); then 1 relay RTT + roster fetch and verify: +122 ms p50 open-time upper bound, check alone 7–20 ms (JPIN `final580.md`, at generation 1 with a saved checkpoint, compute01 at load 10–34; a first anchor verifies from genesis, so FA4 measures real multi-generation chains) | n/a | one in-browser message, < 1 ms (estimate) | already inside sign-in |
| Hostile server can | withhold or delay (tab stays in the honest refusal); nothing else: `s` never crosses it, a replay fails under a fresh `s`, a foreign genesis fails the digest check | n/a | nothing on the wire; withhold the extension's own pairing payload (§3) | withhold; replay an older copy (lower floor on a fresh browser) |
| Residual | stale approver gives a lower floor (max rule keeps a higher local one); hostile served code reads `s` in that tab only (U22 limit, no persistence) | browsers are not hosts: no composite key, no roster record (§10, D501) | only extension users; inherits §3's trust | **any** holder of AccountDek, including one tab that once ran hostile served code, can seal a forged genesis that every later fresh browser adopts; and the writer today is a tab, which D501 (18:20, "no anchor answer") forbids |

(b) is not usable as is, but (a) **is** its anchor-only answer (join-link §6 `tag_anchor`)
re-labelled for browsers: same link shape (§3), same secret rules (§2), same `origin_digest`.
Phishing does not matter here: a person who answers someone else's link gives away a correct,
public anchor. That holds because carriers (a) and (c) carry **only** the public `anchor_record`
(§3): no vault floors, no passkey data, nothing tied to a person.

**Approver checks (a).** A native approver matches `<origin>` against its configured servers and
refuses an unconfigured server, or one for which it holds no verified anchor. A link opened in a
browser (for example by a phone's system camera) is never answered there (D501): the page reads
the fragment, replaces the URL with `<origin>/` via `history.replaceState`, zeroes `s`, and says
"Scan this with the infraternal app".

## 2. Recommended default

**(a) + (c), and the tab stops writing (d).** Every account has an anchored installed client after
genesis (D449: genesis waits for the first app or CLI), so (a) always has an approver. A tab whose
profile has the paired extension takes the anchor from it with no tap (c). A plain tab shows r5's
`unverified` line plus one button, "Set up this browser", which opens a sheet with the QR code and
the link. The app's in-app scanner answers with no confirm tap (M2); the CLI reads the link from a
prompt, never argv. The tab verifies the roster from genesis to at least the record's generation,
saves it, and re-checks the waiting window. Nothing in the flow touches `/v1/ws`; it assumes the
Neon check's five extra fallbacks are gone (S7 of #893).

## 3. One record, two carriers

```text
anchor_record = "IAR1"                   public; 240 bytes, fixed width
              ‖ pin[172]                 Pin::to_bytes(): IFR2, deployment, generation, head, state_digest
              ‖ genesis_digest[64]

vault_floors  = n u16                    private; only ever inside the sealed IXP1
              ‖ n × (vault_id[38] ‖ min_generation u64)

link (tab)    = <origin>/#anchor=<code>&k=<b64u(s)>        join-link §3 shape rules
tag_browser   = HMAC(s, "infraternal/first-anchor/browser/v1" ‖ 0x00
                        ‖ anchor_record[240] ‖ origin_digest[32])

IXP1          = "IXP1" ‖ nonce[32] ‖ passkey_generation u64 ‖ passkey_digest
              ‖ anchor_record[240] ‖ vault_floors          (extension, Q1b; one layout)
sealed        = AEAD under AccountDek, AAD ("extension-pair-floor/v1", user_id, request_id)
```

- **One v1 layout (decided by the orchestrator, 2026-12-11).** `extension-pair-floor/v1` names
  exactly this IXP1 layout. The #830 Q1b build adopts it directly; there is no earlier v1. The
  landed extension-auth amendment says the same (`jdoc-ext-auth-amend` @ dfd69f0a86), and its
  Appendix B tuples name these fields: `(nonce, generation, digest)` = `nonce`,
  `passkey_generation`, `passkey_digest`; the roster anchor `(deployment_id, genesis digest,
  roster floor generation, head, state_digest)` = `pin` and `genesis_digest`; `vault_floors` as
  above. FA1's vectors are the reference for both lanes. Any later change bumps both the magic
  and the purpose; there are no optional fields.
- All integers are big-endian, as in `join-link.md` and `roster.rs`.
- `vault_id` is `VaultId`'s 38-byte ASCII form (`vault_` + 32 lowercase hex), each checked with
  `VaultId::parse`. Entries are sorted strictly ascending by `vault_id`, each `min_generation >= 1`;
  `n` may be 0 and is at most 1024 (47 KB). A wrong magic, a trailing byte, `n` over the cap, a
  bad `vault_id`, a repeat or an entry below 1 fails the **whole** payload closed.
- `passkey_digest` keeps the width #830's contract sets.
- The label `infraternal/first-anchor/browser/v1` joins `every_label_is_unique`
  (`crates/infraternal-roster/src/roles.rs`).

| | Roster anchor | Vault floors | Passkey floor |
|---|---|---|---|
| Carried in | link (a), extension hand-off (c), IXP1 | IXP1 only | IXP1 only |
| Checked at arrival | genesis digest equals the stored one (else fork warning, refuse); then the head rule below | not verifiable at arrival; applied as numbers | nonce, digest vs served manifest (App B) |
| Applied | floor = max(local, record) | per vault max(intact local, record); unknown vault gets the record's | max; equal generation, other digest → keep stored |
| Tab | yes | never from (a) or (c); see below | n/a |

**Head rule at arrival.**
- No intact saved copy, or `pin.generation >= saved.generation`: verify the chain to at least
  `pin.generation`, and require the head at `pin.generation` to equal `pin.head`. FA2 extends
  `TabRoster::open` to expose that intermediate head.
- An intact saved copy of the same deployment and `genesis_digest` already above `pin.generation`
  (a stale approver): keep the saved state and its higher floor; historical heads below it are not
  re-checked.

**A tab's vault floors** are never seeded from the public link or the extension hand-off. The tab
follows the presets rules for its own opens (a floor of at least 1 at first open, raised by each
verified open). After a full wipe it starts there again; that residual is the same as a vault an
approver never opened. A sealed carrier for tab vault floors is not part of this plan.

**Invariant (binding, presets r28).** Each clause has a test in FA8:

1. No vault opens and nothing is verified, signed or approved until the payload has verified. Test:
   payload pending; open, sign, approve and preset-loosen each refused.
2. `vault_floors` commit before any envelope opens, in the first-unlock transaction. Test:
   instrument the store; the floor write precedes the first envelope decrypt.
3. A dropped or corrupt payload unlocks nothing; never "unlock without floors". Test: server drops
   it, then flips one byte; both leave every vault refused and the stores unchanged.
4. A recovery re-pair clears refusals only inside that verified first-unlock transaction. Test: abort
   the transaction after the checks; nothing cleared, "Pair again" still reachable.

The tab mirrors 1 and 3: no terminal opens before the anchor verifies, and a bad tag changes nothing.

## 4. The extension's own roster check (D502 profile)

- **Source:** `anchor_record` in its Q1b payload, from an anchored approver. An approver without an
  anchor refuses to approve pairing ("Pair from a device that's set up").
- **Store:** extension-origin IndexedDB (App C table row "roster anchor"), with the verified roster
  copy and floor, in the same database as the passkey floor and vault floors.
- **Check:** the worker runs the same WASM `TabRoster` (`roster.rs`) on the roster read through its
  token route (i′) and pins each device key from the verified roster. The server-named
  `/v1/mesh/browser-extension/pin` answer is no longer used (audit #4).
- **Hands on (c):** it forwards **only** the public `anchor_record` (deployment, genesis digest,
  roster floor, head, state digest) over the content-bridge `MessagePort` to the top-level page of
  the chosen origin, never `window.postMessage`, and the tab accepts it only there. It never
  forwards `vault_floors`, the pinned passkey list, the passkey floor or anything else from IXP1.
- **Proposed App C amendment** (for the orchestrator to route; this plan does not edit
  `extension-auth.md`). Replace the "Content scripts get only" line (line 171 after the presets amendment, dfd69f0a86) with:

  ```
  - Content scripts get only what a background message hands them, never a key, token, pinned passkey, floor, preset or switch; the sole exception is the public roster `anchor_record` (`docs/design/first-anchor.md` §3), which the bridge may forward only to the chosen origin's top-level page.
  ```

## 5. Anchor loss

With roster-only, loss is no longer a trust downgrade: the tab falls back to the refusal, not to a
server key. It costs a re-scan and possibly floor height.

- **`navigator.storage.persist()`:** called right after the first anchor; `persisted()` shown in
  device details only. Never relied on (grant rules differ per browser: measure in FA10).
- **iPhone Safari tabs:** WebKit's published policy deletes script-written storage of a site unused
  for 7 days, except for home-screen apps. A Safari-tab user would re-scan weekly. Measure in FA10;
  M4.
- **"Was anchored" outside site data:** honestly, a plain tab has nowhere. Cookies, IndexedDB and
  service workers are all site data the server's own origin can clear. With the extension, its
  storage is outside the site's, so (c) silently restores the anchor and its floor after a wipe. A
  passkey `largeBlob` could hold a marker, but support is uneven (M3).
- **`Clear-Site-Data`:** cannot be refused; the browser applies it before any page script. It
  cannot be told apart from a first visit without the extension. The tab shows the same honest
  state as a first visit.
- **The prompt:** r5's line stays ("This browser can't confirm {device} is yours yet, so it won't
  open terminals there.") with the one "Set up this browser" button. No "not checked" line, no
  Inbox item (D498, 12-11). Only a fork (genesis mismatch) or a newer generation warns.

## 6. Rollback floor, everywhere

| Event | Floor after | Can a hostile server lower it? |
|---|---|---|
| First anchor (a) | record `pin.generation`, then each verify raises it | only via a stale approver, to that approver's floor |
| Re-anchor after loss | max(any surviving local, record) | same; a full wipe loses the local floor (residual) |
| Extension pairing | max(local, record) for roster, passkey list and each vault (IXP1) | no: payload sealed, nonce bound; stale approver residual |
| Tab via extension (c) | roster floor only: max(tab local, extension) | no |
| Vault floors (extension) | per vault max(intact local, IXP1) | stale approver keeps that vault at the approver's floor; a vault it never opened falls back to `>= 1` |
| Vault floors (tab) | presets rules on the tab's own opens; never from (a) or (c) | after a full wipe, a replay down to `>= 1` (residual) |
| Normal use | raised after every verify (`keepVerifiedRoster`) | no (roster.rs floor rule) |

## 7. Slices

FA1 comes first: both this plan's lanes and the #830 Q1b build test against its vectors.
UI slices reuse `packages/ui` `bottom-sheet.ts` and `qr-code.on-demand.ts` (bits-ui headless only)
and follow TASTE copy and phone rows; screenshots from a production build.

| Slice | Files | Red → green gate | Depends |
|---|---|---|---|
| FA1 contract + vectors | `contracts/first-anchor.md`, `contracts/vectors/first-anchor/generate.py` | independent Python generator emits `anchor_record`, `tag_browser` and IXP1 vectors; negative vectors (wrong magic, trailing byte, `n` over 1024, bad `vault_id`, repeat, entry 0, wrong label) | none; the #830 Q1b build depends on it |
| FA2 codec + tag | `crates/infraternal-roster/src/anchor_record.rs`, `infraternal-browser-peer` export | vectors byte-exact; every negative refused; fuzz decode 10 min, no panic; `TabRoster::open` exposes the head at `pin.generation`; label in `every_label_is_unique` | FA1 |
| FA3 server relay | `crates/infraternal-server/src/auth/anchor_request.rs` | start/answer/wait, each authenticated to the same `user_id` on an honest server (defence in depth); unknown or expired code refused; an answer that isn't exactly 240 + 32 bytes refused; 10-min life; rate-limited; no field can hold `s` | FA2 |
| FA4 tab flow + sheet | `roster-anchor.on-demand.ts`, `browser-peer.on-demand.ts`, new `first-anchor-sheet` | e2e "fresh sign-in ends anchored without the console hook" (audit #5); forged tag, foreign genesis, wrong head at `pin.generation` refused; stale approver below the saved copy keeps the higher floor; a link opened in a tab is stripped and never answered; no `/v1/ws` socket in the whole flow; `s` in no URL, body or storage; time answer→anchored measured | FA3, #893 S7 |
| FA5 CLI approver | `crates/infraternal/src/browser_anchor.rs` | link from prompt or stdin only, argv refused; unconfigured or unanchored server refused; answers vectors; integration test | FA2, FA3 |
| FA6 app approver | iOS/macOS in-app scanner | scans, answers, confirm tap per M2; refuses a bad shape and an unconfigured or unanchored server; integration test | FA1, FA3 |
| FA7 retire tab sealing | `roster-anchor.on-demand.ts` | no `roster-anchor-save` request from a tab; read path per M1 | M1 |
| FA8 extension roster check + payload | `apps/browser-extension/src/{anchor,opener}.ts` | invariant tests 1–4; audit #4 "pin must come from a verified roster"; storage-spy test includes the anchor; IXP1 matches FA1 vectors | FA2, #830 Q1b build, #893 S8 |
| FA9 extension → tab | `content-bridge.ts`, `roster-anchor.on-demand.ts` | 0-tap anchor; a page-posted fake anchor refused; the port message holds only the 240-byte `anchor_record` (spy test); only the chosen origin's top-level page gets it | FA8, FA4, App C amendment |
| FA10 loss | `roster-anchor.on-demand.ts`, e2e | `persist()` called; server sends `Clear-Site-Data: "storage"`: tab shows the refusal and button, no `/v1/ws`; Safari 7-day behaviour measured on the iPhone | FA4 |

## 8. Morning list

- **M1 Sealed copy (d).** (i) stop tabs writing and reading it; (ii) installed code writes, tabs
  read (0 taps on a fresh browser, keeps the planted-anchor residual). Keeping the tab as writer
  would need D501 reversed. **Recommended: (i)**, the fail-closed default.
- **M2 Confirm tap on the approver.** None or one. The link answer carries only the public
  `anchor_record` (no vault floors, nothing per person), so a phished scan leaks nothing.
  **Recommended: none.**
- **M3 `largeBlob` "was anchored" marker.** Later or now. **Recommended: later**; not needed for safety.
- **M4 iPhone Safari tab.** The setup sheet suggests adding to the home screen, or says nothing.
  **Recommended: suggest it**, after FA10 measures the 7-day loss.

## 9. Unverified

The scan latency (estimate); `persist()` grants per browser; WebKit's 7-day rule on today's iOS;
`largeBlob` support; whether `TabRoster` is already in the extension worker's WASM (size unchanged
if it is); `passkey_digest` width (#830).
