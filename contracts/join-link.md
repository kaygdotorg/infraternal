# Join link contract: a host joins with no words to compare

Status: **r7, 2026-12-10** (#801, Q-U5MW, Q-U5S9, Q-U5DEV, D498).
- **§2–§8 and §10–§12 are frozen for implementation** (r5 and r6 strict
  reviews green).
- **§9 is frozen** as kayg's answer (b): every pre-roster host re-joins by
  link (r7 strict review green).
- r2 answered the r1 review (`join-link-review.md`).
- r3 answered the r2 review (`join-link-review-r2.md`).
- r4 answers the r3 review (`join-link-review-r3.md`: B1, M1–M3, S0–S6 and
  the nits) and the adversarial §9 review (`join-link-review-r3-s9.md`:
  S9-B1, S9-B2, S9-M1–M3, S9-S1).
- r5 answers the r4 review (`join-link-review-r4.md`: R4-B1, R4-M1,
  R4-S1–S3 and the nits).
- r6 answers the r5 review (`join-link-review-r5.md`: R5-M1, R5-S1, R5-S2
  and the nits). r5 cleared §2–§8 and §10–§12 for freezing. The r6 review
  was green; its R6-S1 (scope of the no-lock rule) is folded in.
- r7 writes §9 as kayg's answer (b). The (4a) commitment, lock and release
  machinery is gone from §9, §11 and §12. The r7 review was green; its
  R7-S1 (scope the anchor rule to remote hosts) is folded in, with two
  wording fixes from JU5B in §7 (what the relay check stops, and what
  `--abort` returns to).
- All reviews are in `~/.cache/codex-scratch/JU5-ROLES/evidence/`.

Owner answers (kayg, 2026-12-10):
- Q-U5DEV = (b): device words go now (§10).
- (L): "agreed".
- (4a): "agreed, simple, automatic security". That answer rested on a
  detection claim the r1 review showed was false, so the honest choice went
  back to kayg.
- Q-U5S9 Q1 = (b): "we rejoin, it's fine i am the only user". Q2 is moot.

Decisions: D449 (roster), D491 (untrusted server), D434 (signatures; this
contract adds none), D436 (the server's own host), D498 (this scheme). D498 is
drafted on the orchestrator's TRAIN branch and is not on `dev` yet; its
amendments go through TRAIN as a DECISIONS-only commit.

Changing a byte below is a contract change. Update together, and post the
change on #801:
- this file;
- the independent generator (`contracts/vectors/join-link/generate.py`) and
  its vectors;
- every implementation.

Encoding conventions:
- All integers are big-endian.
- `‖` is concatenation.
- `b64u` is unpadded base64url (RFC 4648 §5).
- `HMAC` is HMAC-SHA-256 (RFC 2104). `SHA-256` and `SHA-512` are FIPS 180-4.
- Labels are ASCII, and each is followed by one 0x00 byte.

## 1. Scope and what this protects

**Scope.** This contract covers **hosts** (`kind = Host`) that join
interactively with `up` or replace their keys with it (§7), and hosts that
predate the roster (§9).

**Devices are out of scope.** This means phones and the Mac app's own device
record. They hold a P-256 key, not the 1,984-byte composite key a roster
record needs. Until a slice gives them composite roster keys, no roster record
of kind `Device` is signed at all (§10).

**What it protects.** When a host joins, three things cross the server, which
is untrusted (D491). A server that swaps any of them owns the host:

- **The offer** goes to the approving device, which signs it into the roster.
  It is the host's installation ID, identity key, WireGuard key, install mode,
  uid and name.
- **The anchor** goes to the host. It is the approver's verified roster pin,
  plus the genesis digest the approver vouches for. From then on the host
  trusts only roster changes that verify forward from it.
- **The proposal** goes to the host. It is the exact roster change that admits
  the host.

**How.** The join link carries a one-time 256-bit secret `s` from the host to
the approving device. It travels in the URL fragment, or in a QR code of the
same link, and browsers never send the fragment to the server. Each side
proves itself with an HMAC keyed by `s`. The server never learns `s`, so it
cannot forge either tag. A 256-bit key leaves nothing to grind and nothing for
a person to compare.

The host signs its possession proof only after it has checked the anchor, the
roster state and a proposal that adds exactly its own record.

**What it does not protect.** The owner was told about these on #801.

- **The approver's own code.** A hostile server that serves the approving
  page's JavaScript can read `s`. Every device-side U5 step has the same
  limit, including signing and the PRF-unwrapped seed. Two things close it: a
  native approver using its own QR scanner, or a verified web app (U19). A
  phone's system camera opens the `https` link in the browser, which is the
  web approver. So the native protection needs the in-app scanner.
- **Phishing.** A person who approves someone else's link admits that
  person's host. The name on the approval screen is the one the host sent; the
  server can't change it. But an attacker's host can call itself anything, so
  the name is no defence against phishing. What helps:
  - the screen says "Only approve a host you're setting up right now";
  - every admin gets a "<host> joined" note (`roster_joined`, source `link`).

  The request's age on that screen comes from the server and is only a hint.

## 2. The secret

- **Source.** `s` is 32 bytes from the operating system's random source,
  drawn fresh for each start request. A retried or restarted `up` draws a new
  `s`. It never reuses one.
- **Where it lives.** Only in memory. It never goes into a log, argv, an
  environment variable, a diagnostic bundle, a file or a core dump.
- **Core dumps.** While `s` lives, `up` sets `RLIMIT_CORE` to 0 on every
  platform. On Linux it also sets `PR_SET_DUMPABLE` to 0.
- **Wiping.** `s` is wiped after use, together with the text and QR buffers
  that held it. On the web it is kept only as a `Uint8Array`, zeroed with
  `fill(0)`, and never held as a string after parsing.
- **Lifetime.** `s` dies with its request: on success, on refusal, or when the
  server's approval lifetime ends. That lifetime is the one
  `parse_start_response` enforces, at most 10 minutes. The approver refuses a
  link whose request is no longer pending.

## 3. The link

```text
<origin>/#join=<user_code>&k=<b64u(s)>
```

- **`<origin>`** is the server's origin in WHATWG ASCII serialisation:
  - scheme `https`, in lower case;
  - host in lower case, as an IDNA A-label, with no trailing dot;
  - port omitted when it is 443;
  - no trailing slash.

  The host uses its own configured server origin, and passes the same string
  to `origin_digest` (§6).
- **`<user_code>`** is the server's 16-character base64url user code
  (`USER_CODE_LENGTH`), from the start reply. It is unchanged from today and
  is in no tag.
- **`<b64u(s)>`** is exactly 43 base64url characters. It decodes to 32 bytes,
  and re-encoding those bytes gives the same 43 characters. That means the
  last character's two spare bits are zero.
- **Exact shape.**
  - The scheme is `https`.
  - The origin is the approver's own origin (web) or one of its configured
    servers (native).
  - The path is exactly `/`, and there is no query.
  - The fragment is exactly `join=` ‖ code ‖ `&k=` ‖ key, in that order and in
    lower case, with nothing before, between or after.
  - There is no percent-encoding and no whitespace.
- **Refusal.** An approver refuses any other link. The page says the link is
  incomplete and that the person should copy or scan it again from the host.
  It shows no Approve control.
- **On load.** Before any network request, the approver:
  1. reads the fragment;
  2. keeps `s` as bytes in memory;
  3. replaces the URL with `<origin>/` using `history.replaceState`.

  This does **not** erase the visit the browser already recorded, or what
  extensions or crash reports saw. Those copies are harmless only because `s`
  dies with its request, and is useless to anyone who is not also the server.
- **Sign-in.** Sign-in, passkey and step-up happen **in the page, without
  navigating away**.
  - `s` never goes into any URL, request body, storage, `postMessage` or log.
  - If a navigation can't be avoided, `s` is dropped and the person scans
    again.
  - Required test: a browser spec opens the link while signed out, signs in,
    and asserts that no request URL or body contains the key.
- **Native approvers** use their own configured origin, and take links only
  from their own scanner or a paste.

## 4. Where the link is shown

- **QR code.** It encodes the exact link string from §3 in byte mode, with
  error correction level M, and nothing else.
- **Terminal.** `up` writes the link and the QR code (as block characters)
  **only to the controlling terminal** (`/dev/tty`), never to stdout or stderr.
- **Refusing link mode.** `up` refuses link mode, and points to setup keys
  (§8), when:
  - there is no controlling terminal (cloud-init, CI, a service);
  - it runs inside a terminal session that the infraternal server relays. That
    session's output passes through the server, so the server would see `s`.
    `up` knows this from the session marker the infraternal agent sets on
    every shell it starts.
- **Limit.** Terminal multiplexers, `script` and terminal recorders can still
  keep the link in scrollback or a file. That copy is useless once the request
  ends. It must not reach the server within those 10 minutes. The copy next to
  the QR code says "Don't paste this link anywhere but your own device".

## 5. The offer

The offer covers only what the host itself knows. Version 1 is for hosts.

```text
offer = "IJO1"                                   4 bytes
      ‖ installation_id                          16
      ‖ SHA-256(identity_key)                    32   (the raw 1,984-byte composite key)
      ‖ wireguard: 0x00 | 0x01 ‖ key[32]         1 or 33
      ‖ kind: u8 = 1 (Host)                      1
      ‖ mode: u8                                 1
      ‖ uid: 0x00 | 0x01 ‖ u32                   1 or 5
      ‖ name_len: u8 ‖ name[name_len]            1 + 1..=128
offer_digest = SHA-256(offer)
```

| What `up` runs as | `mode` | `uid` in the offer |
| --- | --- | --- |
| system install (root service) | 1 (`System`) | absent (`0x00`) |
| user install | 2 (`User`) | present: the install's uid, never 0 |

**The offer travels as raw bytes.** The host sends the exact offer bytes and
the raw 1,984-byte identity key in its start request. The server stores both
unchanged and returns them unchanged to the approver. The server may parse a
copy for its own pages; that copy is never what an approver checks.

The server's existing start request carries uid 0 for a system install
(`devices.rs` accepts `("system", Some(0))`). That legacy field is not part of
the offer and is never mapped into it; for a system install the offer's uid is
always absent.

**The offer fields** are installation ID, identity key (the full bytes whose
SHA-256 the offer holds), WireGuard key or its absence, kind, mode and uid.
`name` is not an offer field: it is not in the roster record, and only the
approval screen shows it. §7 compares records "on their offer fields" in
exactly this sense.

**Validity.** The approver parses the raw offer bytes strictly, front to back.
It refuses the offer, and shows no Approve control, unless all of these hold:

- the marker is `IJO1`, and `kind` is 1;
- each presence byte is `0x00` or `0x01`;
- `mode` is 1 or 2, and `uid` matches the table above;
- the WireGuard key, when present, is not all zeros;
- `name` is 1 to 128 bytes, each one `A–Z`, `a–z`, `0–9`, `.`, `_` or `-`.
  This is today's server rule (`devices.rs` `validate`), so no bidi,
  invisible or look-alike character can reach the approval screen;
- no byte follows the name, and no field is cut short;
- the full identity key is exactly 1,984 bytes, and its SHA-256 equals the
  offer's. It parses as a composite key (`CompositeKey::parse`) only **after**
  that and `tag_machine` checked.

The byte values are those of `MachineRecord`'s canonical encoding
(`crates/infraternal-roster/src/record.rs`). `check_fields` enforces the same
mode and uid pairing for every record (JU5A).

## 6. The tags

```text
tag_machine  = HMAC(s, "infraternal/join-link/machine/v1" ‖ 0x00
                       ‖ offer_digest[32])

tag_approver = HMAC(s, "infraternal/join-link/approver/v1" ‖ 0x00
                       ‖ offer_digest[32]
                       ‖ pin[172]
                       ‖ genesis_digest[64]
                       ‖ proposal_id[64]
                       ‖ origin_digest[32])

tag_anchor   = HMAC(s, "infraternal/join-link/anchor/v1" ‖ 0x00
                       ‖ offer_digest[32]
                       ‖ pin[172]
                       ‖ genesis_digest[64]
                       ‖ origin_digest[32])

origin_digest = SHA-256("infraternal/setup-key/origin/v1" ‖ 0x00 ‖ origin)
```

- **`pin`** is the approver's own verified roster pin, `Pin::to_bytes()`
  (`object.rs`), 172 bytes in all:
  - `IFR2`;
  - deployment[32];
  - generation u64;
  - head[64];
  - state_digest[64].

  In `tag_approver` its head is the proposal's parent. In `tag_anchor` it is
  the approver's current head.
- **`genesis_digest`** is the genesis digest the approver verified. The host
  can't check it, because it starts from a checkpoint. It stores the digest
  as the approver's claim, and uses it only to recognise a fork (§7 step 6).
- **`proposal_id`** is `Delta::digest()` of the proposed change. That digest
  covers the header, the operation, the approver's identity and `keeper_id`
  (`object.rs`). It does not cover the approver's signature, which signs the
  digest, nor `subject_sig` or `keeper_sig`. The host **recomputes** it from
  the proposal bytes and never takes it from the server.
- **`tag_anchor`** is the anchor-only answer (§7, "A record only a person can
  recover from"). It has its own label, so it never checks as a
  `tag_approver` and needs no sentinel `proposal_id`.
- **`origin_digest`** is the function setup keys already use. It becomes
  `pub` in `crates/infraternal-sign-in/src/setup_key.rs`, so there is one
  copy.
- The user code is in no tag. `s` is unique per request, so a tag from one
  request never checks under another request's `s`.
- Every field after the label is fixed width, and `offer` is hashed whole. The
  three labels differ and each ends in 0x00, so a tag never checks as another
  kind.
- Tags are compared in constant time. A tag that isn't exactly 32 bytes is
  refused.

## 7. The flow

**Proposal wire form.** A proposal is the canonical `Delta` encoding (IFR2)
with **both** the `subject_sig` and the `keeper_sig` presence bytes set to 0.
Its operation is `AddMachine` or `ReplaceMachineKey` (op 14), nothing else.
The roster crate gains two proposal-only functions:
- a parser that accepts those two operations with no `subject_sig`;
- `check_proposal(state, proposal)`, which runs every `check_change` rule
  except the possession proof and the keeper countersignature.

Neither path accepts a proposal as a change.

**Which operation.** The approver chooses from its own verified roster:
- **`AddMachine`** when the offer's installation ID is in no record, live or
  retired, and its keys are fresh (`apply.rs` `check_new_machine` refuses
  reused identity or WireGuard keys too).
- **`ReplaceMachineKey`** when a live record has that installation ID with the
  same kind, mode and uid as the offer, and the offer's keys are all fresh
  (the rules of `apply.rs` `check_key_replacement`):
  - the identity key shares neither half (Ed25519 or ML-DSA rho) with any
    live or retired key, the host's own current key included;
  - the WireGuard key, when present, is neither live nor retired, the host's
    own current WireGuard key included.

  The replacement carries the offer's identity key and WireGuard key. The
  record keeps its owner, mesh addresses and tags (`apply.rs`); the approval
  screen says so ("<host> gets new keys and keeps its roles").
- **Anchor only** when a live record equals the offer on every offer field
  (see below).
- **Otherwise** it shows no Approve control and says why:
  - the installation ID is retired: "This host was removed. Set it up again
    with a new installation" (a retired ID never returns, `apply.rs`);
  - a new installation ID whose identity or WireGuard key is already live or
    retired: "This host's keys are already in use. Set it up again with new
    keys";
  - any other live record that fits neither anchor-only nor
    `ReplaceMachineKey`: the same identity key with other changes, a changed
    kind, mode or uid, or a key that is not fresh. It says "Remove <host>,
    then set it up again". Op 14 changes only keys, and only to fresh ones.

1. **Host, starting the request.**
   1. Checks the re-join rule below. A host that holds an anchor stops here
      unless `--rejoin` was given.
   2. Draws `s` and builds `offer`.
   3. Sends today's start request, plus the raw offer bytes, the 1,984-byte
      identity key and `tag_machine`.
   4. Shows the link and the QR code with the start reply's user code (§4).
2. **Approver, opening the link.**
   1. Parses the fragment and removes it from the URL (§3). Signs in within
      the page if it needs to.
   2. Fetches the request by its user code.
   3. Computes `offer_digest` over the returned raw offer bytes, then checks
      `tag_machine`. Until that passes it shows only "Checking…", never a
      field taken from the offer.
   4. Checks validity (§5) and chooses the operation (above).
   5. On any failure it shows no Approve control. It says the link doesn't
      match the request and that the person should start again on the host.
3. **Approver, on Approve.**
   1. Builds the change on its own verified head:
      - `AddMachine`: the record's offer fields equal the offer exactly. The
        owner, mesh addresses and tags are the approver's choice.
      - `ReplaceMachineKey`: the installation ID, identity key and WireGuard
        key equal the offer.
   2. Signs it as the approver: `Admin`, or `Own` for a person's own host
      (R1-N (b); `Approver::Person` in `object.rs`). The key is unlocked for the session (Q-U5KEY), so this
      needs no passkey tap beyond what Q1 already asks for.
   3. Computes `tag_approver` from its own pin, genesis digest and origin.
   4. Sends the proposal, `tag_approver`, `pin` and `genesis_digest`.
   5. Keeps the page open and waits ("Waiting for <host>…", G5).
4. **Host, on a proposal.** It runs these checks in this order. It stops at
   the first failure, ignores that proposal, and keeps waiting until the
   request ends.
   1. Recomputes `proposal_id` from the proposal bytes, then checks
      `tag_approver`.
   2. Fetches the checkpoint at `pin` and verifies it against `pin`. This is
      a checkpoint admission: the host-side pin store admits a starting state
      from a checkpoint and its pin, not only from genesis. The host needs no
      history before the pin.
   3. Runs `check_proposal` on that state: parent equals the pin's head,
      generation is `pin.generation + 1`, and the approver signature and
      authority pass under `apply.rs` rules.
   4. Checks the operation:
      - `AddMachine`: its record equals the host's offer on every offer
        field;
      - `ReplaceMachineKey`: the installation ID, identity key and WireGuard
        key equal the offer, and the live record for that installation at
        the pin has the offer's kind, mode and uid.
   5. **Only then** signs its possession proof, `subject_sig`, and sends it
      back. For `AddMachine` it signs `machine_statement(deployment, record)`;
      for `ReplaceMachineKey` the replacement statement (`object.rs`
      `possession_statement`).
5. **Server and keeper.**
   1. The server attaches `subject_sig` and hands the change to the keeper.
   2. The keeper orders it only while its head is still the proposal's
      parent.
   3. If the head has moved, the proposal is stale. The approver page
      re-signs on its new head, but only after it has verified that newer
      head itself. It repeats step 3, with the same `s`, **at most 3 times**
      per request, then stops: "The roster kept changing. Try again." Every
      re-signed proposal goes back through the host's checks in step 4.
6. **Host, after signing.** `subject_sig` covers the record or the
   replacement, not one proposal. The keeper runs on the server, so the server
   can commit any approver-signed proposal for it with that signature. So the
   host accepts **any** committed change that does all of the following:
   - verifies forward from a pin it checked under a valid `tag_approver` in
     this request;
   - is keeper-signed;
   - is an `AddMachine` or `ReplaceMachineKey` that leaves a live record
     equal to its offer on every offer field.

   It doesn't require the generation ID to match one it saw. Then:
   1. It pins the new head. It stores as its anchor `(deployment,
      genesis_digest)`, taking the `genesis_digest` from the tag whose pin
      the accepted chain verifies from. Its floor is the committed
      generation.
   2. It keeps listening for such a commit for **10 minutes after its last
      signature**, even past the request lifetime, so that a commit landing
      at the deadline isn't lost.
   3. Later, if it meets the same deployment with a different genesis digest
      on an authenticated link, it reports that to admins as fork evidence
      and never drops it.
7. **Both sides** wipe `s`.

**Keeper forks.** The keeper runs on the server, which holds its key (D491).
It can sign two children of one parent: the host's change on the old head for
the host, and another change on the main chain. The host is then parked on a
branch without the main-chain change. That gives the server nothing beyond
withholding changes, which it can do anyway (D449). It leaves evidence: two
keeper-signed changes with one parent. A host that later meets the main chain
reports them to admins as keeper equivocation and keeps both.

**Downgrade is closed.**
- An approver shows no Approve control for any host join request that lacks
  an offer and a valid `tag_machine`. That includes requests opened from the
  waiting list, the Inbox or a push. Those say "Scan the code on the host's
  screen to approve" instead.
- A host refuses any approval without a valid `tag_approver` or `tag_anchor`.
  It has no CA certificate or receipt fallback.
- The server's legacy `join_machine` approval path for hosts is removed in the
  same change that ships this.
- §10 says what approvers may sign at all.

**A record only a person can recover from.** A host that signed and then lost
the commit has its record live while it holds no pin. For example, it crashed
during the 10-minute window. Recovery:
1. A new `up` run, with the same durable installation ID and keys, starts a
   new request.
2. The approver sees that a live record equal to the offer on every offer
   field already exists. Instead of a change, it sends only the anchor: its
   current pin, its genesis digest and `tag_anchor`.
3. The host checks `tag_anchor`, admits the checkpoint at that pin, and
   requires its own record to be **live** in it (not retired) and equal to its
   offer on every offer field. On success it pins as in step 6.
4. A `tag_anchor` that arrives with proposal bytes is refused, and so is a
   `tag_approver` that arrives without proposal bytes.

If the fields differ, recovery takes the "Which operation" path above:
`ReplaceMachineKey` when every key is fresh, otherwise "Remove, then set it up
again".

**Re-joining.** A host that holds any anchor refuses link mode **at start**,
before it draws `s` ("This host is already in a roster. Run `up --rejoin` to
join again"). So no approval is wasted. `up --rejoin` is for a person at the
host, for the same deployment or another one (for example a host that
predates the roster, §9, or after a re-genesis). It runs in this order:
1. **Checks first, changes nothing:** a controlling terminal, and no relayed
   session marker (§4). It refuses otherwise. This stops a person from
   showing the link through a terminal session the server relays. It does
   not stop a server that drives a shell as the host's user: such a server
   can clear the marker or capture the terminal. That server already acts as
   the host's user, or as root on a system install, so it gains nothing new.
2. **Enters a durable re-joining state.** It writes the state to disk first,
   then tells the running infraternal agent over its local socket and waits
   for the answer. An agent that isn't running reads the state when it
   starts. While re-joining:
   - the peer gate admits **no** peers;
   - `roster.genesis_proof` and `roster.genesis_reset` are refused;
   - nothing from the old roster is trusted, though its files stay.
   The state survives a restart. The agent stops using its in-memory pin
   when it enters the state, and reloads from disk when it leaves.
3. **Runs the normal flow** (steps 1–7).
4. **On success,** it writes the new anchor, pin and roster store beside the
   old ones in a new directory, then switches a single pointer (a symlink
   or a small pointer file) to it with one atomic `rename(2)`. Only then does it
   remove the old anchor, stored roster and pin, and leave the
   re-joining state. A crash at any point leaves either the old set or the
   new set in force, never a mix, and the re-joining state still set.
5. **If the join fails or the person stops,** the host stays in the
   re-joining state, with no peers. `up --rejoin` again starts a new request.
   `up --rejoin --abort` (same checks as step 1) returns the host to the set
   in force: the old set before the pointer switch, the new set after it. A
   host that had no anchor (a pre-roster host, §9) returns to that
   state: no anchor.

The server's own host is not re-joined this way. It is reset only by the
server's deliberate re-genesis step (JU5B `roster.genesis_reset`, §9). That
step clears its anchor directly and leaves its gate open until the new genesis
admits it. That gives the server nothing: it configures that host's peers
itself (D436).

## 8. Setup keys (headless joins)

The `ifk_` v1 format is unchanged. It already carries `EnrollmentPin`
(`crates/infraternal-sign-in/src/setup_key.rs`):
- deployment[32];
- genesis[64];
- origin digest[32].

The admin's device makes the key, and it travels outside the server, copied
into cloud-init or similar. A key made in a plain browser tab inherits the
approver limit in §1.

The installer steps are new in this contract and not built yet; `up.rs` says
the handoff "is being built":
1. Parse the pin. Check that `origin_digest(own configured origin)` equals
   the pin's origin digest **before** sending the bearer.
2. Verify the `ClaimReceipt` change chain from the pinned genesis.
3. Require its own record, equal to the record it claimed.
4. Set its floor to the receipt's generation.
5. On any mismatch, pin nothing.

**Follow-up, not in this contract:** an `ifk_` v2 that also carries a
checkpoint `Pin`. Setup-key joiners would then start from a checkpoint, and
the server wouldn't need to keep full history for them (kayg wants server
state small).

## 9. Hosts that predate the roster: each re-joins by link

kayg's answer (Q-U5S9, 2026-12-10): **(b)**, "we rejoin, it's fine i am the
only user". There is no trust-on-first-use cutover. No host that predates the
roster enters it except through the §7 link flow.

**Why.** Only the server can reach a host that predates the roster, and it
alone tells the person's devices that host's keys. Any automatic cutover
would trust the server for which key each host has. Reviews r1–r6 showed what
that leaves open (a server-made key under a host's name, an invisible host,
and lockouts on failed attempts). A link re-join removes that trust: the
approver signs exactly the key the host showed in its own link.

**Genesis.**
- The genesis holds the admins, the keeper delegation and the server's own
  host (K1). It holds **no** remote host.
- The genesis plan takes no remote inventory. It sets aside every entry that
  isn't the server's own host, whatever the server sends; any entry whose
  `kind` isn't `Host` is set aside too. Tests: an inventory with a remote host
  or a `Device` entry yields a genesis without it.
- The server's own host is the server's by definition (D436). It gets its
  record and its K1 roles at genesis through `roster.genesis_proof` on its
  inherited local socket only, and it admits that genesis over the same
  socket. It is the one host that takes a genesis from the server.
- No role is carried into the genesis for any remote host. Roles come back
  only after a host re-joins, granted by an admin.

**Remote hosts never take a genesis or a roster from the server.**
- A remote host refuses `roster.genesis_proof` and `roster.genesis_reset` on
  every remote link. Both answer only on the inherited local socket of the
  server's own host.
- A remote host gets an anchor only from a valid `tag_approver` or `tag_anchor` (§7)
  or from a setup-key pin (§8). It never admits a genesis, checkpoint or
  roster that the server sends in any other way.

**Re-joining.**
- A person runs `infraternal up --rejoin` on each pre-roster host, at SSH or
  the console, **never** in a terminal session the server relays (§4, §7),
  and approves the link on their phone or another approver.
- A pre-roster host holds no anchor, so plain `up` link mode works as well.
  `--rejoin` gives the §7 re-joining state either way.
- The host's existing durable installation ID and keys are offered, so the
  approver chooses `AddMachine` (§7 "Which operation").

**Until a host re-joins:**
- it holds no anchor, and its peer gate admits everything, as before the
  roster;
- roster hosts don't admit it as a peer, because it isn't a roster member;
- the person's devices don't list it as a roster host. It appears only in a
  separate "Not in your roster yet" list with a "Re-join" action that explains
  the `up --rejoin` step. That list comes from the server, so it is a reminder
  only: a host the server leaves out of it is absent, and the person re-joins
  it all the same.

**Limits.**
- A host that only the server can reach has no channel the server doesn't
  see. It can't re-join, and stays outside the roster.
- The approver limit in §1 applies: on a web approver whose JavaScript the
  server serves, the server can read `s`. A native approver with its own
  scanner, or a verified web app (U19), closes that.

**Re-genesis cost.** A deliberate new deployment (R1 (a), or the server's
re-genesis step) leaves every remote host holding the old anchor. Each needs
`up --rejoin` by a person at a non-relayed terminal. The server's own host is
reset by `roster.genesis_reset` alone.

## 10. What approvers sign, and words

- **Approvers sign a change that adds or replaces a host key only in these
  ways:**
  1. the §7 link flow (`AddMachine` or `ReplaceMachineKey`);
  2. genesis (§9);
  3. `IssueSetupPolicy`. A setup-key claim (`ClaimSetupUse`) has no
     approver signature; the keeper orders it against that admin-signed
     policy.

  There is no other path, whatever a request's `mode` says. In particular no
  approver signs `ReplaceMachineKey` outside §7.
- **Open: `AddAdmin` and `AddPerson`.** Their key material also crosses the
  server. No contract covers them yet; they get their own before the second
  admin flow (Q-U5ADM2) ships.
- **Devices get no roster record of kind `Device`** until the device slice.
- **Device words are removed too** (kayg, Q-U5DEV (b), 2026-12-10: "yeah,
  just do this now because this is only one server"). A device reaches the
  waiting list with nothing to check who it is, and an admin approves it
  there; kayg accepts that loss. That path admits no roster record, so a
  device gets no roster trust and no host link (no terminal, session or
  host actions). An approved device still joins the server's mesh
  coordinator: it gets a mesh IP, the peer list (keys, mesh IPs, DNS
  names, public and LAN endpoints) and the relay list, it can send
  rate-limited relay wakes, and it peers with hosts that hold no roster
  anchor and with other devices. A host that holds a roster anchor admits
  only roster members at its peer gate, so it refuses a device. Pre-roster
  hosts and devices don't gate peers by roster. It can renew its own client
  certificate until an admin revokes it. A wrongly approved device reaches
  exactly that much. Devices move to the
  link scheme when they have composite roster keys. Device joins were the
  only callers of `crates/infraternal-sign-in/src/match_words.rs`, so it is
  deleted. CLI sign-in and the route challenge keep their `user_code` check,
  and account recovery keeps its BIP-39 phrases.
- **Host words are removed,** together with the downgrade closure in §7. The
  host-side words were derived locally, but the approval page's words came
  from the server. Removing them is safe only together with §7's refusal of
  untagged requests.

## 11. Labels and statements

These are added to the label registry test (`every_label_is_unique`,
`crates/infraternal-roster/src/roles.rs`):

- `infraternal/join-link/machine/v1`: foreign label;
- `infraternal/join-link/approver/v1`: foreign label;
- `infraternal/join-link/anchor/v1`: foreign label;
- `infraternal/setup-key/origin/v1`: foreign label.

The registry test checks equality. These labels are also prefix-free, because
each is followed by 0x00. §9 adds no label and no statement kind.

## 12. Vectors

`contracts/vectors/join-link/vectors.txt` is the exact output of the
independent generator `generate.py`, which uses only the Python standard
library. Every implementation must reproduce it byte for byte. It covers:

- the four offer shapes: with and without a WireGuard key, system and user;
- all three tags;
- negative tags: swapped direction (each pair of labels), wrong secret, wrong
  offer, wrong origin, wrong pin, wrong genesis, wrong proposal, truncated,
  missing;
- offers that must be refused: bad marker, kind 2, system with uid 1000, user
  with no uid, uid 0, mode 3, an all-zero WireGuard key, a presence byte of 2
  (WireGuard and uid), an empty name, a 129-byte name, a name with a space,
  `/`, `@` or a non-ASCII byte, a truncated offer, a trailing byte;
- origin canonicalisation: `:443` dropped, upper-case input, an IDN host;
- the link, and links that must be refused: fragment shapes, `K=`,
  `http://`, a foreign origin, a path, a query.

The test identity key is not a valid composite key. Implementations hash the
raw bytes before parsing (§5), so the tag vectors run without parsing it.

**Tests owed by L0 and the lanes:**
- the proposal parser refuses every operation except `AddMachine` and
  `ReplaceMachineKey`;
- `tag_anchor` with proposal bytes is refused, and `tag_approver` without
  proposal bytes is refused;
- `up --rejoin` refuses in a relayed session before changing any file;
- §9: a remote host refuses `roster.genesis_proof` and
  `roster.genesis_reset` on a remote link; a remote host admits no genesis
  or roster the server sends outside §7 and §8; the genesis plan sets aside
  every remote host and every `Device` entry.

**Measure (NS6):**
- what serving a checkpoint costs per join: bytes and server CPU at 10, 100
  and 1,000 hosts;
- the host's checkpoint-admission time.

Post both on #801 with L0.
