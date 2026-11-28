# Reserved GotaTun receive service

J1359 · [#260](https://git.kayg.org/kayg/infraternal/issues/260) · D397 · Research prototype

The hub should give TCP and interactive peers access to receive work when
many enrolled peers send UDP continuously. Equal peer turns reduced loaded
p99 in J1316 but cost about 10% ordinary throughput. J1328 recovered that
throughput by batching, then lost 15.0% aggregate TCP goodput and 23.5% on
the slowest TCP peer in the 90-UDP/10-TCP mix. J1268's scheduling after AEAD
also lost TCP goodput in that mix. J1249 found that capping CoDel reduced TCP
goodput further. These results put the prototype before AEAD and keep the
D397 mark-first delivery policy. [Prior measurements and fixtures](https://git.kayg.org/kayg/infraternal/issues/260)

## Who qualifies

Use one score per configured peer. A packet updates it only after AEAD,
replay acceptance and inner-source authorization. Each TCP packet and each ICMP
packet up to 128 bytes adds one point, capped at eight. Other packets debit two
points. Six points earn the reserve for up to one second after the last
eligible packet. The prototype reads the IPv4 protocol or IPv6 base next
header. It does not walk IPv6 extension chains. A pure TCP peer can earn
service at bulk rates, and a small TCP or ICMP probe stream can earn service
irrespective of the peer's encrypted packet size. A peer sending both TCP
and UDP earns service according to its recent mix.

A low-rate rule risks penalizing bulk TCP precisely when protection is
needed. In the J1328 mix, each flood peer offered about 11 Mbit/s on
average while even the slowest TCP peer at the pin delivered 74.7 Mbit/s.
A low-rate cutoff between those numbers would favor the UDP peers.
Ciphertext length can describe small UDP datagrams as readily as TCP ACKs, and sender markings would need an explicit trust and rollout
policy. The authenticated protocol score is testable using the existing
TCP/UDP fixture. Its thresholds are prototype settings. A lightly used
interactive peer can miss the six-packet threshold, an authorized peer can
send TCP-shaped traffic to earn service, and the score cannot isolate
individual flows inside one peer. UDP-based interactive traffic has no
general reserve signal in this prototype.

## How work is shared

The prototype builds on J1328's batch preparation and bounded per-peer
queues. [Fork prototype](https://git.kayg.org/kayg/gotatun-fork/commit/323cc0c5db791a34479cf47ec9a20c18e4e04a1b)

The live receiver index selects the configured peer. The last authenticated
endpoint and fresh score decide which class its FIFO joins on activation.
Each class uses the same per-peer deficit round robin. While both classes
have queued work, alternate by charged bytes to give each class 50% of
scheduled work, up to one peer turn of rounding. A lone class can spend
every turn. A datagram costs its ciphertext length plus 256 charged bytes
for fixed processing work.

At the end of staging a receive batch with a reserve peer and eight or more
ordinary peer queues, apply a 48 KiB charged-work budget before preparation.
Ordinary work can use 24 KiB plus the reserve's unused allowance. Only
excess confirmed ordinary datagrams are shed. Keep whole datagrams if
dropping one would leave part of the budget unused. Staged reserve and
roaming candidates can take the batch above the budget and remain subject
to the original queue bounds. A single class can drain the ordinary batch
without a pressure cap. Queue setup and servicing triggered by a full
queue can precede this batch-end check. The budget describes work staged
inside the engine and cannot protect against drops in the UDP socket or
physical link.

During rekey, live indices for the same peer share its FIFO and score.
Peer replacement gets fresh state. Before crypto, revalidate the selected
index against the configured peer. A new endpoint starts in the ordinary
class and retains J1328's bounded roaming slot. A roaming packet arriving
behind confirmed traffic in an active reserve FIFO keeps its receive
position, with at most one such packet waiting. AEAD and replay acceptance
still govern endpoint updates. Handshakes and cookies continue through the
existing control paths. Original receive timestamps reach CoDel.

## Cost and keep rule

The classifier adds a score and optional monotonic timestamp per peer, one
clock sample per receive batch and one per authorized completion run. Each
authorized packet does a bounded protocol read and score update. The
existing endpoint hint lock also reads eligibility. Scheduling adds two
active lists and a class balance updated per turn. Pressured batches may
walk bounded FIFO tails before AEAD. There is no new timer, worker or
per-packet allocation in the reserve logic. The J1328 queue and staging
costs remain part of the comparison with the dev pin.

Compare against `db9d51d0` on backup01 with interleaved cells and baseline
A/A windows. For one and eight CUBIC flows collect throughput, loss-aware
RTT p99 and CPU per delivered Gbit. For ten bulk TCP peers, one idle
probe, and ninety UDP peers at a 1 Gbit/s offered payload rate, also collect
slowest TCP peer, delivered UDP, socket loss and the class work counters
in a separate diagnostic run. Keep the prototype only if ordinary
throughput and CPU/Gbit fall within observed A/A noise and TCP goodput and
p99 both improve in the mix. The document and prototype are research
deliverables. Any production pin or change to D397 requires owner review.
