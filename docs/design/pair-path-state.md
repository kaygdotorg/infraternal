# Pair path state table (#580, Slice D)

**Status:** implemented in `crates/infraternal-mesh-node/src/pair_path.rs` · **Plan:** `docs/design/mac-recovery-plan.md` §2

One module (`pair_path.rs`) owns the direct-path state of a peer pair. Other parts of
`infraternal-mesh-node` and `infraternal-plugin-mesh` send events to it and read its
decisions; no other module mutates direct-path state, candidate lists, proof epochs, or
address back-offs.

## States

Each peer pair with at least one direct address is in one of two modes:

- **Relayed (`on = false`)**: traffic uses an active relay link (or waits for one). Every
  non-backed-off direct address (`endpoint` and `others`) is probed on traffic-paced rounds.
- **Direct (`on = true`)**: traffic uses `endpoint`. Only `endpoint` is probed. When a
  data plane can prove a direct move (`EndpointUpdater::direct_move`), a handshake proof
  runs asynchronously tagged with `ProofToken { epoch, address }`. Until it succeeds the move
  is `provisional`.

Per-pair state also holds:
- `epoch: u64`: monotonically increasing generation counter. Every transition that changes
  the pair's path or network context increments `epoch`, invalidating any in-flight proof.
- `backoff: HashMap<SocketAddr, BackoffEntry>`: keyed by canonical address
  (`direct_probe::canonical`). Each entry holds `(failures, until)`.

## Engine timers and constants

Every timer in `pair_path.rs` names the engine timer it depends on:

| Constant | Value | Engine dependency / reason |
|---|---|---|
| `DIRECT_PROOF_WAIT` | 12 s | WireGuard / GotaTun `REKEY_TIMEOUT` is 5 s plus up to 333 ms random jitter (`REKEY_TIMEOUT_JITTER_MAX_MS`). The first handshake initiation leaves at `t = 0`, the second at `t <= 5.333 s`. 12 s covers two full attempts plus > 1.3 s RTT margin so one lost packet does not fail a proof (J1487-1). |
| `DIRECT_BACKOFF_INITIAL` | 30 s | Initial quiet period after a direct address answers probes but fails a handshake proof (J1487-1). |
| `DIRECT_BACKOFF_MAX` | 600 s (10 min) | Cap for exponential back-off: 30 s, 60 s, 120 s, 240 s, 480 s, 600 s. Always expires without needing an OS network event. |
| `DIRECT_SILENT` | 5 s | How long the currently tracked `endpoint` may go without a probe answer before another answering candidate in `others` replaces it while relayed. |

## Transition table

| Current state | Event | Guard | Next state | Actions / invariants |
|---|---|---|---|---|
| Relayed | `probe_targets(now)` | — | Relayed | Returns `endpoint` + `others` excluding addresses where `now < backoff[addr].until`. Caller also excludes `is_own_address(addr, wg_port)`. |
| Direct | `probe_targets(now)` | — | Direct | Returns `[endpoint]` (unless backed off). |
| Relayed | `heard_from(now, from, lost)` | `is_backed_off(from, now)` | Relayed | Ignored (`false`). |
| Relayed | `heard_from(now, from, lost)` | `canonical(endpoint) == from` | Relayed | If `!lost`, `heard = Some(now)`. Returns `true`; caller records RTT sample. |
| Relayed | `heard_from(now, from, lost)` | `!lost`, `from` matches `c` in `others`, and (`endpoint` silent >= `DIRECT_SILENT` or backed off) | Relayed | Swaps `endpoint` with `c`; resets `samples` and `answered`; `heard = Some(now)`. Returns `true`. |
| Direct | `heard_from(now, from, lost)` | `canonical(endpoint) == from` and not backed off | Direct | If `!lost`, `heard = Some(now)`. Returns `true`. |
| Relayed | `enter_direct()` (path rule chose `Path::Direct`) | `can_choose(now)` (`answered && !is_backed_off(endpoint, now)`) | Direct | `on = true`, `provisional = true`, `epoch += 1`. Caller publishes direct move and captures `current_proof_token()`. |
| Direct | `finish_proof(token, true, now)` | `token.epoch == epoch` | Direct | `provisional = false`. Removes `backoff[canonical(token.address)]`. Returns `ProofOutcome::Proven`. |
| Direct | `finish_proof(token, false, now)` | `token.epoch == epoch` | Relayed | Increments `failures` for `canonical(token.address)` and sets `until = now + backoff_duration(failures)`. Clears `samples`, `answered`, `heard`. Sets `on = false`, `epoch += 1`. Returns `ProofOutcome::Rejected { left_direct: true }`; caller resets selector and runs `settle` to return to relay. |
| Any | `finish_proof(token, _, now)` | `token.epoch != epoch` | Unchanged | Ignored (`ProofOutcome::Stale`). No back-off recorded, no path change. |
| Direct | `leave_direct()` (path rule chose relay, or explicit `leave_direct`) | `on == true` | Relayed | `on = false`, `samples` cleared, `epoch += 1`. Caller resets selector and settles onto relay. |
| Relayed, or proven Direct | `network_changed()` | — | Same mode | `epoch += 1`, `backoff.clear()`. Any in-flight proof from the old network becomes stale and is ignored; previously failing addresses are tried again immediately. |
| Provisional Direct | `network_changed()` | — | Relayed | As above, and it leaves direct. Returns `true`; the caller resets the selector and runs `settle`, so a ready relay link carries the pair at once. A new move needs new probe answers and a new proof. |
| Any | `readdress(addresses)` | `addresses.is_empty()` | Relayed (no direct) | If `on`, leaves direct (`on = false`, `epoch += 1`, caller resets selector and settles back to relay). Clears `PeerState.direct = None` and retains the epoch for the lifetime of the peer. Adding back the same address cannot revive a proof. |
| Any | `readdress(addresses)` | `on && addresses.contains(&endpoint)` | Direct | Prunes `backoff` entries not in `addresses`; updates `others`. `endpoint` and `epoch` stay intact. |
| Any | `readdress(addresses)` | `!on` or `!addresses.contains(&endpoint)` | Relayed | Prunes `backoff` entries not in `addresses`. If `on`, leaves direct (`on = false`, `epoch += 1`, caller resets selector). Sets `endpoint = addresses[0]`, resets `samples`/`answered`/`heard`, updates `others`. |

## Pair registrations

Each `add_peer` makes one registration. Removing or replacing it calls `Peer::retire` before a
new one can start. Under the publication lock, `retire` drops the links, the published relay and
the waiting proof, makes queued route writes stale, and closes the registration's `WriteGate`.
Every engine write passes that gate and holds it until it ends.

## What proves a direct move

`direct_proof.rs` runs the proof for both engine workers. A completed handshake counts only if:

- it answers an initiation that this move sent. Two fresh initiations replace both that the
  engine remembers, so it refuses the reply to an older one;
- its reply did not come from the relay shim the pair left (`HeldReplies`);
- the engine's confirmed endpoint is then the expected address.

Any other answer points the engine at the address again and asks once more, until
`DIRECT_PROOF_WAIT` ends. A later endpoint write by the worker, or a caller that stops waiting,
ends the proof.

The phone's recheck after an underlay change (`recheck_direct`) runs the same proof against the
endpoint that the engine uses then. It starts nothing while a move is still unproven.

## Wakes on a relay carrier

| Work | Woken by | Idle cost |
|---|---|---|
| Path-MTU check (`watch_relay_mtu`) | A relayed packet of a pair, at most once per second | none |
| Carry watch, TCP | The first packet after a network change, or one deadline (next token, end of the 30 s window) | none |
| Carry watch, QUIC | Every 20 ms after a network change until the first packet, at most 30 s | none outside that window |

QUIC keeps the 20 ms poll because an acknowledgement alone shows that the relay carries again,
and Quinn counts such packets but does not report them.

## Invariants

1. **No permanent ban.** Every failed-proof back-off expires at `now >= until` (30 s to 10 min) on every OS, even when no network-change event arrives.
2. **No stale proof can revert or back off a newer state.** Any network change, return to relay, address replacement leaving `endpoint`, or new direct move bumps `epoch`.
3. **A node never probes or answers itself.** `DirectProbes` ignores pings whose token is in its own `in_flight` map, and `probe_round` filters out `is_own_address(target, wg_port)`.
4. **A removed pair writes nothing.** After `retire` returns, no engine write of that
   registration runs or can start, also when its replacement has the same key.
5. **An old or relayed reply proves nothing.** See "What proves a direct move".
6. **One proof covers two handshake attempts.** `DIRECT_PROOF_WAIT` (12 s) exceeds two `REKEY_TIMEOUT` intervals with max jitter (10.666 s).
