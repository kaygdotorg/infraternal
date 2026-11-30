# GotaTun reserved receive share grill

J1359 · D397 · **Approved 2026-11-28** · [Forgejo #260](https://git.kayg.org/kayg/infraternal/issues/260)

The owner chose a reserved share for TCP and interactive traffic when many
enrolled peers compete for receive work. This grill asks how traffic earns
that share, when the engine uses it, and what would justify a production
change. The deployed queue policy is D397's mark-first CoDel.

On 2026-11-28 the owner answered “agreed with all” five recommendations.
The approved experiment uses authenticated protocol history, a borrowable
50% reserve with 25% as the next comparison arm, staging under pressure,
and one bounded peer budget across live session indices. Adoption requires
mix90 TCP goodput and loss-aware p99 both to improve beyond A/A, with
ordinary 1- and 8-flow throughput, CPU/Gbit, and single-flow p99 holding.

## What the measurements show

| Engine or experiment | Ordinary flows | 90 UDP peers and 10 TCP peers |
|---|---|---|
| J1316, equal peer turns before decryption | p99 improved from 5.80 to 2.61 ms at 1 flow and 39.6 to 3.4 ms at 8 flows. Throughput fell about 10% in both cases. | Slowest TCP peer fell from 55.9 to 36.0 Mbit/s. |
| J1328, batched equal turns | Recovered throughput. Single-flow p99 rose from 6.31 to 11.02 ms. | TCP goodput fell 15.0%. Slowest TCP peer fell from 74.7 to 57.2 Mbit/s. |
| J1268, fair queuing after decryption | Eight-flow throughput fell 4.5% and CPU/Gbit rose 8.3%. | TCP goodput fell 9.6% and TCP p99 rose 16.1%. |
| J1249, capped CoDel | | At 1.0 Gbit/s offered UDP, caps of 16, 64 and 256 reduced TCP goodput by 43%, 16% and 24%. |

[J1316, J1328, J1268 and J1249 reports](https://git.kayg.org/kayg/infraternal/issues/260)

A J1359 exploratory branch was built and measured before the approval
requirement arrived. It used authenticated TCP/small-ICMP history, a 50%
borrowable class share, and bounded shedding before crypto. In mix90, TCP
goodput rose from 1.047 to 1.164 Gbit/s, against a 4.0% A/A gap. Bulk p99
held at 17.13 to 17.16 ms. Single-flow p99 rose from 6.01 to 11.07 ms.
Ordinary throughput stayed within A/A noise and CPU/Gbit fell. Both
diagnostic runs dispatched about 64.5% of their charged work to the
reserve, including borrowed service. The result supports further study
of early admission. The p99 result fails the keep rule for this branch.
[J1359 measurements and raw cells](https://git.kayg.org/kayg/infraternal/issues/260#issuecomment-108230)

## 1. What earns access to the reserve?

- **Recent authenticated protocol history.** Use one score per configured
  peer, updated after AEAD, replay acceptance and inner-source
  authorization. TCP or small ICMP adds credit and other traffic spends
  it. An expiry keeps stale history from qualifying the next burst.
  The first prototype tested six points, an eight-point cap and one-second
  expiry. Short-lived TCP flows can miss the threshold, authorized peers
  can send TCP-shaped traffic, and interactive UDP uses ordinary service. The fixture exercised TCP and UDP classification together.
- **Recent rate, packet size or ACK timing.** A rate cutoff can favor a
  low-rate flood peer over bulk TCP. In J1328 the UDP senders averaged
  about 11 Mbit/s offered each, while the slowest TCP peer delivered
  74.7 Mbit/s at the pin. Small ciphertext also covers small UDP packets.
  ACK-clock inference would need its own bidirectional state and evidence.
- **Explicit marking.** Configured peer classes can protect interactive
  UDP. This requires an owner-managed trust policy and can grant a mixed
  peer priority regardless of what it sends.

**Recommendation:** Start from authenticated protocol history for this
TCP-focused experiment. Measure sparse peers, clients that mix TCP and
UDP, and deliberately misleading authorized traffic before proposing
production defaults. Treat the score as a scheduling hint.

## 2. How much work should the reserve get, and when?

- **50% while both classes have queued work.** Account by ciphertext
  bytes plus a small fixed per-datagram charge. Let a ready class borrow
  all unused service. Keep per-peer FIFO and deficit round robin inside
  each class. J1359 tested 50% with a batch-end admission cap and gained
  TCP goodput. Its mixed p99 stayed flat.
- **A smaller reserve, such as 25%.** Gives ordinary peers a larger floor
  while both classes have work. Measure it against 50% at the same offered
  load. The existing run cannot establish its effect on p99.
- **Strict priority.** Gives a qualifying peer first access to every
  ready turn. Sustained qualifying traffic can starve ordinary peers.

**Recommendation:** Use 50% as a comparison arm, with a borrowable
ordinary share. Measure where queue time accrues before tuning the
percentage. Keep the dev pin as the control and use 25% to test the
goodput and latency trade-off after locating the bottleneck.

## 3. Where should classification and scheduling run?

- **Pressure-only staging on the existing receive path.** Keep ordinary
  batches on the pinned path and stage classified data only when
  different traffic classes compete for bounded receive work. Measure a
  pressure signal based on ready work and queue age. The classifier costs
  one score and timestamp per peer, a bounded header read per authorized
  packet, and shared clock reads per batch and completion run. Charge
  queued work per datagram and byte. Bound the work and memory retained
  ahead of crypto.
- **Always stage as in J1328.** Reuses its batching and peer-local FIFO.
  J1328 and the exploratory branch both had single-flow p99 near 11 ms,
  against about 6 ms on their pins. The runs cannot isolate the cost of
  always staging from other differences.
- **Schedule after decryption.** Gives access to authenticated inner flow
  headers. Crypto has already been spent on every admitted packet.
  J1268 lost TCP goodput and p99 in this fixture.

**Recommendation:** Compare pressure-only staging with the pinned path.
Measure arrival-to-prepare, prepare-to-crypto and completion-to-TUN
separately. Verify the same receive timestamps reach D397's CoDel.

## 4. What happens during roaming and rekey?

- **Keep one bounded peer budget across live session indices.** The live
  receiver index selects a provisional peer. The confirmed endpoint and
  fresh score can qualify a FIFO for the reserve. Keep a bounded ordinary
  path for unknown endpoints and separate service for control. Revalidate
  the peer and index at dispatch. AEAD and replay acceptance still
  govern endpoint updates. A replacement peer starts with fresh state.
- **Give every live index match the peer's reserve.** Saves an endpoint
  hint and gives rebindings immediate access. Data that only carries the
  visible index can then compete for the provisional reserve.

**Recommendation:** Keep the bounded roaming path, existing control
admission, and peer-local order. Exercise rebinding, rekey overlap,
allowed-source rejection and peer replacement in isolated fixtures.

## 5. What result would earn adoption?

**Recommendation:** Require both TCP goodput and loss-aware p99 to
improve in mix90 beyond the paired A/A spread. Also require ordinary
1- and 8-flow throughput and CPU/Gbit within A/A noise, and check
single-flow p99 against its own control. Report the slowest TCP peer,
flood delivery, idle-peer p99 and socket drops. Use interleaved windows
with matched offered UDP, plus a separate instrumentation run. Keep the
current pin pending the measurement verdict. Product adoption and any D397
change come back to the owner with the receipts.

## Approved experiment result

The pressure-only fork `e46ce4e` held ordinary throughput, CPU/Gbit and
single-flow p99 against the pin. In mix90, TCP goodput rose from
1.007 Gbit/s to 1.120 at 50% and 1.116 at 25%. The gains of 11.3% and
10.8% cleared the 1.1% A/A gap. Bulk TCP p99 went from 17.315 ms to
16.822 and 17.052 ms. Both p99 moves were within the 9.4% A/A gap, so
the experiment kept the production pin at `db9d51d0` at the time.

Separate diagnostic windows recorded 15.39–17.50 ms p99 from packet
receipt to preparation. The sampled prepare-to-crypto dispatch and
completion-to-TUN enqueue stages each stayed below 0.9 ms p99. A next
experiment would split the receive-to-prepare interval into socket wait,
scheduler time, and peer-lock time before changing the reserve again.
[Measurement tables and raw cells on #260](https://git.kayg.org/kayg/infraternal/issues/260)
