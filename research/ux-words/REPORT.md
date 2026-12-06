# Twelve words for better UX and architecture (J1753, #691)

Date: 2026-12-05. Base: origin/dev 5a089e965. Design study only: no product code changed.

Source: 13 screenshots the owner shared of a list by Lauren Tan ("learn new words. you can only
ask for what you can imagine"), kept in `~/orch/evidence/words/` on hd01. The list has 12 words.
Each word has a one-line meaning in the screenshots; I quote the idea in my own short words.

Constraints I held every proposal to (all from the repo):

- Performance and battery come first (CLAUDE.md). Zero idle timers, rAF loops and polls (owner, 2026-12-02).
- 120 fps, input-to-paint in one 8.3 ms frame (D375).
- "No overshoot, ever" (TASTE §3). "Work is instant; animation never gets in the way" (TASTE §3).
  Keyboard actions never animate (TASTE §3).
- Passkey taps: do not add a new one; report it as a question (owner, 2026-12-02).
- Kayg is the only user: no compatibility work (owner, 2026-12-02).
- Post-quantum by default for any new crypto (owner, 2026-12-03). None of the proposals below add crypto.
- No other products' names in code. This document may name products.

"Decided" below means a decision number or TASTE row that already exists. "Owner decides" marks a
possible conflict. Nothing here is approved. Per the grill rule, nothing gets built before the owner answers.

## 1. The twelve words

Each entry has: meaning, where we already apply it, proposals.
Proposals are tagged **[UI]** (polish) or **[ARCH]** (architecture).
Effort: S = under 1 day, M = 1-3 days, L = more. Risk is low, med or high.

### 1.1 Coyote time (a short grace after the rule says "too late")

Meaning: build for how people really act, not for how the rules say they should act.

Already in the product:
- Close with a 30 s undo: the shell lives 30 s after the close (D218, `DECISIONS.md` around line 2092).
- Keys typed while the link is down are kept and sent on return, shown by a small key (D271, D265).
- 44 px touch targets for arrow ends (TASTE §3, "Arrows are flexible and snappy").
- Typo-tolerant search (TASTE §2).

Proposals:
- **[UI] Grace on the approval card.** The card lives while a passkey tap is in flight. If the person
  taps just as the request expires (clock skew, slow phone), accept a tap up to about 2 s late when the
  server-side request is still unused and the signature is valid. Effect: no "expired" for a tap the
  person saw as on time. Cost: S. Risk: med, because it touches approval timing (security review needed).
  Conflict: none decided; the owner decides. It must not widen what a tap can approve (D336: a tap is bound to one action).
- **[UI] Grace for a drag that leaves the target.** When an arrow end or a window edge is dropped within
  about 8 px outside a valid target, snap to it. Pointer capture already exists. Cost: S. Risk: low.
- **[UI] Grace for "last tap wins" on a pill that is mid-morph.** Today a re-tap retargets (`DECISIONS.md` around line 555: strong ease-out CSS transitions, so a re-tap retargets). Keep it; add a test that a tap during the first 60 ms of a morph is not lost. Cost: S. Risk: low.
- **[ARCH] Undo window for more actions, not only close.** Rule edits already say "Applies immediately with Undo" (TASTE §5, "Edit in place"). Extend the same toast-undo to host removal from the sidebar? Conflict: the removal confirm rows (TASTE §5) decide a red confirm for removal. A confirm and an undo together is a double gate. Owner decides. Recommendation: no; keep the confirm.

### 1.2 Hitstop (a tiny freeze that makes a hit feel heavy)

Meaning: pause for about 0.1 s at the key moment so an action feels like it mattered.

Already in the product:
- Haptic buzz of 6-12 ms in toolbar edit and mesh arrow snap (`core-screen.ts` `buzz()`, `canvas/mesh/arrows.ts`).
- "Snap-fit": a crisp landing cue when a connection snaps (TASTE §3).

Direct conflict: a real freeze blocks the frame. TASTE says input is never blocked, work is instant,
and animation only presents a finished result. So we do not freeze the app.

Proposals:
- **[UI] "Settle hold" instead of a freeze.** On three commit moments only (passkey approval accepted,
  a Publish going live, a host joining the mesh), the confirming element holds its final look for about
  100 ms (no motion, no new paint) before the toast opens. The app stays interactive; only that one
  element waits. It costs no timer while idle: one `setTimeout` per event, cleared on any input.
  Effect: the moment reads as "done" rather than flickering past. Cost: S. Risk: low.
  Conflict: "Work is instant" (TASTE §3) is about the work; this holds only the presentation. Owner decides.
- **[UI] Haptic on commit for phones.** One 10 ms vibrate on the same three moments. `navigator.vibrate`
  does not exist on iOS Safari, so this works on Android only. Name that platform limit in the doc and
  UI. Cost: S. Risk: low. Battery: none while idle.
- Rejected: a frame freeze in the terminal when a command ends. It would delay key echo (D375 row 1).

### 1.3 Impact frame (one frame drawn very differently)

Meaning: break the pattern for one instant to mark what matters.

Already in the product:
- Red danger button and confirm cards for removals (TASTE §5). Danger colour is the "break".
- Reduced motion is respected (TASTE §3).

Proposals:
- **[UI] One-frame mark for real emergencies only.** When a peer key changes unexpectedly, a host is
  revoked, or a signature check fails, the affected pill inverts for one frame (about 8-16 ms), then
  settles to the persistent danger state. Use for at most three event types, so it keeps its meaning.
  Cost: S. Risk: med: it is a flash. A single flash is below the WCAG 2.3.1 limit of three per second,
  but it must be off under `prefers-reduced-motion`, and the state must be readable without it.
  Conflict: TASTE "No flash after a split, ever" is about a bug flash. Owner decides if a deliberate flash is allowed.
- **[UI] Do not use it for success.** Success gets the settle hold (1.2). Using both would blur the signal.

### 1.4 Perceived latency (people judge speed with their eyes)

Meaning: visible progress feels shorter than a blank wait of the same length.

Already in the product:
- Last screen back from the device's copy in one frame (D259, D375 row "Reconnect: last screen back").
- Predictive echo, default on (D130, `host-echo-signal.ts`), measured 14 ms felt at 150 ms RTT
  (`research/feels-local/REPORT.md`).
- First paint under 1 s on a mid-range phone (D375). "Progress lives where the thing is" (TASTE §5).
- An offline shell for the public assets (`offline-cache.ts`).

Gaps I could confirm in the repo: I found no skeleton or shimmer placeholder code in `apps/tracer/src`
or `packages/ui/src` (search for "skeleton" and "shimmer" found nothing).

Proposals:
- **[UI] Static skeletons, never animated.** For list-shaped panels that wait on the server (Access,
  Mesh rules, Secrets, Publish), draw the final row shapes at once in a flat tone. No shimmer: a shimmer is
  a timer or compositor loop, which breaks the battery rule. Show it only after 120 ms so fast loads
  never flash. Cost: M (one shared component in `packages/ui`). Risk: low.
- **[UI] Stage the Add host wizard progress by real stages.** Already the rule (TASTE §5, circle split
  by stages). Check that every stage reports real progress, not a guess. Cost: S.
- **[ARCH] Cache the last good view per panel in memory, paint it first, then reconcile.** This is the
  "last screen" idea applied to panels. D312 forbids persisting private drawings to disk for cold offline
  start, so keep it in RAM only. Cost: M. Risk: med (stale data shown as fresh; see 1.12).

### 1.5 Optimistic UI (show success first, undo quietly on failure)

Meaning: do not make people wait for an answer you can safely guess.

Already in the product:
- Layout edits: per-tab optimistic intents over the last confirmed document, with server receipts
  (`apps/tracer/src/canvas/model/journal.ts`, D312). A tab never silently drops an unconfirmed edit.
- Mesh arrows: "A change shows at once (optimistic) and the server's answer settles it: a refusal puts
  the arrow back and says why" (TASTE §3, #1172).
- Predictive echo for typed keys (D130).

Proposals:
- **[ARCH] Make the journal a shared pattern.** Mesh rules, tags, Secrets metadata and Access rule edits
  should use the same `pending -> confirmed | rolled back` model, not one-off code. One definition per
  concept (CLAUDE.md "Reuse first"). Cost: M-L. Risk: med.
- **[ARCH] Show the pending state honestly.** A pending change gets a faint mark (for example a lighter
  tick) that turns solid on the receipt. A rollback animates back with the reason in the toast. This
  uses `ease-out` and no overshoot (TASTE §3). Cost: S once the journal is shared.
- **[ARCH] Where optimism is wrong.** Never for approvals, passkey-bound actions, grants, revocation, key
  rotation, or anything with a security effect. The person must see the real state (see D336 and the
  "not a delayed downgrade with undo" row in the D273 area). Say this in the pattern's doc.

### 1.6 Graceful degradation (fail a little, not completely)

Meaning: hide the broken part and keep going.

Already in the product:
- Coordinator outage: "Nothing that already works stops when the coordinator is down"; only new joins,
  grants and changes need it (D416, `DECISIONS.md` around line 5778). Mesh keeps working on the last
  known rules with no time limit; peers behind on rules are shown (D166).
- Relay failover and home relay (D402). One status icon per window (D271, TASTE §5).

Proposals:
- **[ARCH] A degraded-mode map.** Write one table (in `docs/`) that lists each service (coordinator,
  relay, logs node, recorder, publish node) and what the product does with it down: what keeps working,
  what the UI shows, what is blocked and why. Several rows are decided; the table finds the missing ones.
  Cost: S (docs), then M for gaps. Risk: low.
- **[UI] Disable, do not hide, with the reason.** When the coordinator is down, "Add host" and "Grant"
  stay visible but inert, with one line: "Needs the server, which is not reachable. Existing hosts still work."
  This matches "Information scent" (1.8). Cost: S-M.
- **[ARCH] Per-panel error boundaries.** A failing panel (Secrets list, mesh view) shows an inline "could
  not load, try again" and the rest of the canvas keeps working. Check each on-demand chunk
  (`*.on-demand.ts`) for a load failure path. Cost: M. Risk: low.

### 1.7 Progressive disclosure (basics first, the rest when asked)

Meaning: do not make everyone pay for features few need.

Already in the product:
- "Extended info" setting shows more in the machine tab (TASTE §5, "No More tab").
- Details-only paths and raw server text (TASTE §5, "Offer the way forward").
- "Pick the right behaviour instead of offering choices" (TASTE §2). Settings behind a gear (remote-screen window, D349 neighbourhood).

Proposals:
- **[UI] Audit settings for decisions we could make for the person.** TASTE already prefers fewer
  choices. List every Settings row; for each, mark "default is right for 95 %" and move those behind one
  "Advanced" row inside that section. Cost: S (audit), M (changes). Conflict: TASTE bans a vague "More";
  name it by what it holds ("Network details"). Owner decides names.
- **[UI] Phone shell: one primary action per page.** The tab bar has icons only (TASTE 2026-12-02). Check
  that each page shows one primary action and puts the rest in the overflow menu.

### 1.8 Information scent (labels must promise what people want)

Meaning: people click the label that looks closest to their goal.

Already in the product:
- Search finds every action by its words (TASTE §2). Plain words for states (TASTE §2). COPY.md
  proposes UI copy rules (status: proposed, not adopted, #598).

Proposals:
- **[UI] Goal-word audit of palette entries and tab names.** For each top task (add a host, approve a
  device, share a window, publish a service, find a secret), list the words a person would type, and check
  each finds the right entry in the palette. Add aliases where it fails. Cost: S. Risk: none.
- **[UI] Error and disabled-state messages state the next step.** "Offer the way forward" is a rule;
  run it over every toast string. Cost: S.
- **Decision to ask:** adopt COPY.md? It is "proposed" since 2026-11-27.

### 1.9 Liveness (something good must eventually happen)

Meaning: doing nothing is safe but useless. A system must make progress.

Already in the product:
- Reconnect with bounded, jittered backoff and a quick first retry (`connection.ts`, D259).
- Liveness lease on one control stream (D265, D300). Input kept, never lost, during a dead link.
- "Try again" retries now (`connection.ts` line ~600).

Gaps: a person can sit on "reconnecting" with no end. Backoff is bounded, but the UI never says the
retry will stop or ask for help.

Proposals:
- **[ARCH] Every wait has a visible upper bound and an exit.** For each long wait (connect, approval
  pending, publish pending, add host stage), define the time after which the UI changes from "working"
  to "stuck: here is why and what to do" (retry, copy the log line, open Details). Cost: M. Risk: low.
- **[ARCH] Approval requests expire visibly.** A pending approval shows who it is waiting on and when it
  expires; at expiry the sender gets a clear message. Check existing Inbox behaviour first. Cost: S-M.
- **[ARCH] Liveness tests.** For each state machine (connection, resume, add host, update), a test that
  every non-final state has an outgoing transition after a bounded time. Cost: M.

### 1.10 Deadlock freedom (waiting must never form a circle)

Meaning: if waiting can form a loop, one day it will. Add a rule that breaks it.

Already in the product:
- Rust rules: `unsafe` forbidden, `unwrap` and `expect` denied (workspace lints). ENGINEERING.md calls the
  timeout "a generous deadlock guard".
- A known test hazard: repeated mesh tests in one namespace fail (Honcho note, J1805c). That is state
  leakage, not a deadlock, but it shows how shared state bites.

Proposals:
- **[ARCH] Write down the lock order and the await rule.** Each crate that holds more than one lock or
  channel across an await states its order in the module doc (D345 style). Add a clippy lint
  `await_holding_lock` at deny level if not already on (it is part of clippy's default `suspicious`
  group; check that pedantic deny keeps it). Cost: S-M. Risk: low.
- **[ARCH] Timeouts on every cross-process wait.** Agent, shim and server waits already have deadlines
  in places (D300). Audit for any wait without one. Cost: M.
- **[ARCH] UI: two panels that wait for each other.** Example: an approval card that needs an unlock that
  needs an approval. The Inbox rule ("pending actions come to the person", TASTE §5) helps; add a test
  with the CA locked and an approval pending (D168 flow). Cost: S.

### 1.11 Linearizability (once confirmed, everyone sees it)

Meaning: after "done", no one may read the old value.

Where it matters for us: grants, revocation, rules, rotation.

Already in the product:
- Revocation reaches each peer on reconnect; the UI shows peers still behind (D166). This is a deliberate
  weaker guarantee: eventual, with visible lag. It is the honest choice with a coordinator that can be down.
- Layout edits carry revisions and receipts (journal base_revision).
- Coordinator is the one writer; HA later is active/active with an odd count (D416). Consensus choice is
  foundational and so is the owner's.

Proposals:
- **[ARCH] Name the guarantee per data class.** A table: layouts (per-tab optimistic, one writer,
  linearizable at the coordinator), rules and grants (eventual at peers, with "N peers behind"),
  revocation (eventual, with the lag shown). The UI says "Revoked" only when the coordinator confirmed, and
  "Revoked on 3 of 5 machines" while peers catch up. Cost: S (docs), S-M (copy). Risk: low.
- **[ARCH] Do not promise more.** If HA arrives, the owner chooses the consensus approach. I do not
  propose one (foundational choices rule).

### 1.12 Vacuously true ("all passed" when nothing ran)

Meaning: a claim about an empty set is true and says nothing.

Already in the product:
- Rule impact preview with a capped receipt (J1606, `crates/plugins/mesh/src/api/rule_impact.rs`): it
  pages over people times hosts and shows totals. This is the right shape: the count is part of the claim.

Gaps to check (I did not verify these; each is a place to look):
- A gate row that reports pass when its test filter matched zero tests. `scripts/verify` uses
  `set -euo pipefail`; I did not find a "ran at least N" check for Rust or Playwright rows.
- Status text like "Up to date", "No problems", "All hosts reachable" when the check list is empty or
  the last check is old.

Proposals:
- **[ARCH] Gate: every test row reports its count and fails on zero.** Cost: S-M. Risk: low. Needs a
  review of each row's output format.
- **[UI] A status claim always carries its denominator and its age.** "Up to date" becomes "Up to date,
  checked 2 min ago". "All 12 hosts reachable" not "All reachable". Empty state says "No hosts yet", not
  a green tick. TASTE already says a tick only means success. Cost: S-M.
- **[UI] A mesh rule preview with zero matches says "matches no one"** in a warning tone, not a calm
  success. Cost: S.

## 2. Terminal, reconnect, Console, approvals, mesh, Secrets, Publish, phone: where it lands

| Area | Words that help | One-line proposal |
|---|---|---|
| Terminal input and prediction | perceived latency, optimistic UI, vacuously true | Show prediction state honestly: on, off (full-screen app or echo off), and why. A test that prediction ran N keys. |
| Reconnect after network change | liveness, graceful degradation, coyote time | Stuck-after-N-seconds message with a retry and a reason. Keep typing kept as key icon (D271). |
| Console windows | progressive disclosure, graceful degradation | Panel-level failure only hides that panel. Static skeleton while loading. |
| Approvals and passkey taps | coyote time, impact frame, liveness, linearizability | Late-tap grace (security review), visible expiry, no optimism. No new tap. |
| Mesh status | graceful degradation, linearizability, vacuously true | "N peers behind" stays; add denominators and ages. Degraded-mode table. |
| Secrets | perceived latency, optimistic UI, information scent | Static skeleton, optimistic metadata edits via the shared journal, search aliases. Never optimistic for reveal or delete. |
| Publish | hitstop, liveness, vacuously true | Settle hold when live; every pending stage has a bound and a reason. Health claim carries age. |
| Phone shell | progressive disclosure, hitstop (haptic), perceived latency | One primary action per page; Android haptic on commit; static skeletons. |

## 3. Ranking: top 10 by value over cost

Value: 3 = people feel it often or it prevents real harm. Cost: S = 1, M = 2, L = 3.
Score = value / cost. Ties: lower risk first. This is my judgment, not a measurement.

| # | Proposal | Type | Value | Cost | Risk | Score |
|---|---|---|---|---|---|---|
| 1 | Status claims carry denominator and age; zero-match is a warning (1.12) | UI | 3 | S | low | 3.0 |
| 2 | Gate rows report test counts and fail on zero (1.12) | ARCH | 3 | S | low | 3.0 |
| 3 | Name the consistency guarantee per data class; "N of M machines" copy for revocation (1.11) | ARCH | 3 | S | low | 3.0 |
| 4 | Goal-word audit of palette entries and aliases (1.8) | UI | 2 | S | none | 2.0 |
| 5 | Settle hold plus Android haptic on three commit moments (1.2) | UI | 2 | S | low | 2.0 |
| 6 | Visible upper bound and exit for every long wait (1.9) | ARCH | 3 | M | low | 1.5 |
| 7 | Degraded-mode map for coordinator, relay, logs, recorder, publish (1.6) | ARCH | 3 | S then M | low | 1.5 |
| 8 | Static skeletons, shown after 120 ms, no shimmer (1.4) | UI | 2 | M | low | 1.0 |
| 9 | Per-panel failure boundaries (1.6) | ARCH | 2 | M | low | 1.0 |
| 10 | Shared optimistic journal for rules, tags, Secrets metadata (1.5) | ARCH | 3 | L | med | 1.0 |

Not ranked (needs a security review first, so not cheap): late-tap grace (1.1).
Not ranked (needs the owner's taste call): impact frame (1.3).

## 4. Conflicts and questions for the owner

Each question: what it is, where the person meets it, today, options, recommendation.

1. **Settle hold (1.2).** What: the confirming element holds its final look for ~100 ms before the toast
   opens. Where: after a passkey approval, a Publish going live, a host joining. Today: the toast appears at
   once and the moment passes quickly. Options: (a) none; (b) hold ~100 ms, element only, input never
   blocked; (c) hold plus Android haptic. Cost: S. Recommendation: (c). Conflict to rule on: TASTE "Work is
   instant; animation never gets in the way". My reading: it is about work and input, and this blocks neither.
2. **Impact frame (1.3).** What: one inverted frame on a pill for a real emergency. Today: a persistent
   danger colour only. Options: (a) no; (b) three event types only, off under reduced motion. Cost: S.
   Recommendation: (a) now. A flash is the risky member of this list; try it in the mockup first (section 5)
   and decide by eye. Conflict: TASTE "No flash after a split, ever" (a bug rule, not a ban on design).
3. **Late-tap grace (1.1).** What: accept an approval tap up to ~2 s after expiry. Today: expired means
   rejected. Options: (a) no; (b) 2 s, same action, unused request, valid signature. Recommendation: (a)
   until a real "expired but I tapped in time" case is logged. This touches D336 (a tap is bound to one
   action) and needs a security review. It adds no new tap.
4. **Static skeletons (1.4).** Options: (a) none; (b) flat shapes after 120 ms, no shimmer; (c) shimmer.
   Recommendation: (b). (c) costs battery with a running animation (owner rule, 2026-12-02).
5. **Undo for host removal (1.1).** Conflict with the red confirm rule (TASTE §5). Recommendation:
   keep the confirm, no undo.
6. **Adopt COPY.md (1.8).** Proposed since 2026-11-27, #598. Recommendation: adopt, with the goal-word audit.
7. **Gate zero-count rule (1.12).** Options: (a) fail on zero for all rows; (b) per-row minimums.
   Recommendation: (a), with an allow list for rows that may legitimately run zero.

No proposal needs a new passkey tap, new crypto, a new timer that runs when idle, or an old-data path.

## 5. Candidates for the shell mockup (one preview only)

Per the owner's rules, every mockup change goes into the one shell preview (branch
j1522-app-shell-mockup, published only by the orchestrator). I did not touch it. Candidates, best first:

1. **Static skeleton rows** in Access or Secrets with a `scale=large` state (1.4). Easy to judge by eye; ink and paper, desktop and phone.
2. **Status claims with denominator and age** across the mesh pill and update row, plus the zero-match
   warning in the rule preview (1.12). Pure copy and tone, no motion.
3. **Settle hold plus haptic** on "Approve" and "Publish" confirmation (1.2). The owner can feel it on a real
   phone; Android only for the buzz, so say so on the screen.
4. **Degraded coordinator state** (1.6): a mesh view with the coordinator down, "Add host" inert with its
   reason, existing hosts live, "3 of 5 machines have the new rule" (1.11).
5. **Impact frame on a revoked host pill** (1.3), behind a mock-only switch, so the owner can accept or
   reject it by eye. Reduced motion shows the persistent state only.

Each needs a grill answer first (section 4), then a Sonnet 5.5 UI job against `docs/design/TASTE.md` and the
shared components in `packages/ui`.

## 6. What I checked and what I did not

Checked in the repo: D130, D166, D218, D259, D265, D267, D271, D312, D336, D375, D402, D416, D440;
TASTE §2, §3, §5; `research/feels-local/REPORT.md`; `host-echo-signal.ts`, `connection.ts`,
`canvas/model/journal.ts`, `core-screen.ts` (`buzz`), `canvas/mesh/arrows.ts`, `canvas/status.ts`;
`crates/plugins/mesh/src/api/rule_impact.rs`; `scripts/verify` (head); `Cargo.toml` lints.

Not done: no web research beyond the screenshots (the list's own pages are the source), no measurements,
no mockup, no build. The "I found no skeleton code" and "no zero-count check" statements are from grep
and a head-of-file read; a reviewer should confirm them before the owner relies on them. Line numbers cited as "around" are approximate.
