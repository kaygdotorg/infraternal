# What takes GotaTun past 10 Gbit/s (J1970, #787, #260)

**Job:** J1970 (Claude Opus 5.5) · **Date:** 2026-12-07 · **Status:** study only, nothing ships ·
**Decision owner:** kayg · **Cites:** D331, D348, D456, D457, D476, J1140, J1230, J1860

The owner asked: "what more avenues are left to push GotaTun past 10 gbit/s?"
This study measures and ranks. It does not choose a library, an engine or a rig: those are the
owner's (foundational rule).

## 1. Short answer

- **One tunnel tops out at about 5.5 Gbit/s per physical core per end** (MTU 1420, Zen 2 at
  this VM's clock, glibc build), about 6.0 Gbit/s with mimalloc as the static product build
  ships it (#522). The engine is CPU-bound, not link-bound: the same veth carries 34 Gbit/s of
  plain TCP on one core.
- **Crypto is about one third of that cost.** ChaCha20-Poly1305 runs at 16-17 Gbit/s per core
  (ring and AWS-LC both). The other two thirds are per-packet work: device logic, memory
  management, syscalls, scheduling.
- **The pipeline does not scale across cores.** Adding the SMT sibling adds 13%. Splitting the
  same CPUs into two tunnels adds 17% more. A rough Amdahl bound from the measured parts puts
  one pipeline near 8-9 Gbit/s per end, even with unlimited crypto workers.
- **So 10 Gbit/s at MTU 1420 needs two things together:** several independent pipelines per
  device ("lanes", the J1230 follow-up), and about 2 physical cores per end. Cutting per-packet
  cost (allocator, device logic, GRO copies) is the cheaper multiplier that makes each core do
  more. A jumbo tunnel MTU (8920) already gives 9.0 Gbit/s on one core with SMT, +44%.
- **mimalloc is worth +8-9%** on these glibc builds. The static product build already uses it
  (#522), so that gain is already in the product.
- **io_uring, AF_XDP and zero-copy sends can win at most the syscall share: 8-12%.** They are
  not the path to 10 Gbit/s.
- **No host we have can show 10 Gbit/s through one tunnel today** (section 2). The owner must
  choose a rig before any 10 Gbit/s claim can be tested (Q1).

## 2. The rig

### 2.1 What we have (surveyed 2026-12-07 03:00Z)

| host | CPU | state | usable for this? |
|---|---|---|---|
| infraternal-perf-01-backup01 | 6 vCPU Ryzen 7 3700X (Zen 2, AVX2, AES-NI, no AVX-512) | quiet, perf lock | yes, but only 3 physical cores (2.2) |
| infraternal-dev-01-compute01 | 16 vCPU i9-9900K | 0% idle, 13% steal, 4 gates queued | no |
| build01-std, dev-02 | 10 vCPU ARM64 each | gate slots busy, no sudo on build01 | no |
| hd02 | unknown | not reachable | not yet |

No host has a 25G link. The cross-VM pairing tops out near 3 Gbit/s on virtio (J1140).

### 2.2 The perf VM has 3 physical cores, not 6

The guest's `lscpu` reports one thread per core. A pinned two-thread AEAD run says otherwise
(`topo.txt`):

| vCPU pair | ring seal, 2 threads, 1420 B |
|---|---|
| (0,5), (1,2), (3,4) | 19.9-20.5 Gbit/s |
| any other pair | 31.8-32.4 Gbit/s |

One thread gives 15.9-16.5 Gbit/s on every vCPU. So (0,5), (1,2) and (3,4) are SMT siblings
of three physical cores. The usual layout (engine A on 1,2 and B on 3,4; J1170, J1860, D348's
"two CPUs per endpoint") gives each endpoint **one physical core with SMT**. Earlier results
stay valid as relative comparisons. They are not two-core results.

### 2.3 The rig used here

[kit/bench.sh](kit/bench.sh): two network namespaces joined by a veth pair, under
`perf-run --root`, widened to CPUs 0-5 in a transient scope (as J1860 did). Every address lives
only inside the namespaces, with no default route. The script refuses to run if a veth end
leaks into the host namespace, and a trap removes everything on exit (network hygiene rule).
iperf3 3.21, 20 s per run (2 s omitted), receiver Gbit/s. Each cell runs twice, the second pass
in reverse order. The two runs of a cell agree within 1-3%, and steal stayed under 300 of
680,000 jiffies.

Binaries: GotaTun fork pin `e9fc584a298f`, built on compute02 with `--release`, glibc and the
system allocator: `gotatun-ring` (the product's backend today), `gotatun-awslc` (the D457 target
backend), and a frame-pointer build for profiles. wireguard-go 0.0.20250522 from nixpkgs.
Kernel WireGuard is a reference only (D456): it cannot be pinned, and its crypto runs in softirq
on whatever CPU the traffic hits.

### 2.4 The rig's own ceiling

| row | Gbit/s (r1 / r2) |
|---|---|
| plain TCP over the veth, 1 flow, 1 vCPU per side | 34.5 / 34.3 |
| plain TCP, 8 flows, 1 vCPU per side | 34.2 / 34.1 |
| plain TCP, 8 flows, 2 vCPUs per side | 49.7 / 49.4 |

The veth path is 5-8 times faster than any tunnel on it. Every tunnel row below is engine-bound.

## 3. Measurements

### 3.1 Engines, one physical core with SMT per end (A=1,2 B=3,4), CUBIC

| arm | 1 flow Gbit/s | 8 flows Gbit/s | CPU s/Gbit, both ends (8 fl) |
|---|---|---|---|
| GotaTun, ring | 6.18 / 5.99 | 6.23 / 6.25 | 0.54 |
| GotaTun, ring, BBR | - | 6.32 / 6.33 | 0.54 |
| GotaTun, AWS-LC | 5.95 / 5.94 | 6.36 / 6.18 | 0.53 |
| wireguard-go | 5.32 / 5.24 | 5.12 / 5.08 | 0.68 |
| kernel WireGuard (unpinned) | 2.94 / 2.92 | 2.51 / 2.97 | n/a |

AWS-LC and ring are level (inside 2%), so the D457 move to AWS-LC costs no throughput.

### 3.2 GotaTun across CPU layouts, 8 flows

| layout (A / B; iperf3) | Gbit/s | CPU s/Gbit | note |
|---|---|---|---|
| 1 / 3 (one whole core per end, sibling idle) | 5.50 / 5.52 | 0.36 | receiver at 100% of its core |
| 1,2 / 3,4 (core + SMT sibling) | 6.23 / 6.25 | 0.54 | +13% for +50% CPU time |
| 1,2,3 / 4,5 (1.5 cores / 1 core) | 6.79 / 6.91 | 0.52 | |
| 1,2 / 3,4,5 (1 core / 1.5 cores) | 6.92 / 7.18 | 0.56 | |
| **two tunnels, 1/3 and 2/4** (same CPUs as 1,2 / 3,4) | **7.29 / 7.28** | 0.52 | +17% over one tunnel |

In the one-tunnel, core-plus-sibling row no thread is saturated. The two Tokio workers run at
about 0.5 core each and the two crypto workers at 0.3, and the engine CPUs are 11-18% idle. Its
queue sampler (`GOTATUN_DIAG_QUEUES`) shows where packets wait:

- receiver: decrypted packets waiting for the TUN writer, p50 1,100-1,300 and never below 128;
- sender: packets read from the TUN waiting for encryption, p50 about 750.

So the limit is the hand-offs and order of one pipeline, not CPU time.

Splitting the same CPUs into two independent tunnels gives +17%. J1230 found the same +17% with
two tunnels on the cross-VM pairing.

### 3.3 Knobs that need no code change, 8 flows, A=1,2 B=3,4

| knob | Gbit/s | vs 6.24 | meaning |
|---|---|---|---|
| one crypto worker (`GOTATUN_BENCH_CRYPTO_WORKERS=1`) | 4.96 / 5.04 | -20% | parallel crypto is worth +25% today |
| every run to a worker (`GOTATUN_DIAG_FORCE_WORKERS`) | 6.12 / 6.20 | -1% | the default already offloads bulk runs |
| every run inline (`GOTATUN_DIAG_FORCE_INLINE`) | 5.01 / 5.10 | -19% | |
| crypto workers pinned to CPUs 1,2 | 5.18 / 5.19 | -17% | hard pinning hurts |
| TUN TSO/GSO off | 2.59 / 2.60 | -58% | batching is essential, and it is already on |
| UDP receive batch 128 (default 64) | 6.39 / 6.30 | +2% | bigger batches add little |
| veth MTU 9000, tunnel MTU 1420 | 6.18 / 6.23 | 0% | the underlay MTU alone changes nothing |
| tunnel MTU 4000 | 8.17 / 8.20 | +31% | |
| **tunnel MTU 8920** | **9.00 / 9.00** | **+44%** | CPU s/Gbit 0.54 -> 0.37 |
| tunnel MTU 8920, one whole core per end | 7.29 / 7.30 | +33% vs 5.51 | |

Per-packet cost dominates. Bytes per packet move throughput far more than any queue knob.

### 3.4 Crypto alone, one core, in place, 64 packet buffers ([kit/aead-bench](kit/aead-bench))

| library | seal 64 / 512 / 1420 B, Gbit/s | open 1420 B | 1420 B seal, 2 / 4 threads on separate cores |
|---|---|---|---|
| ring 0.17.14 (ChaCha20-Poly1305, AVX2) | 3.39 / 12.4 / 16.3 | 17.1 | 32.3 (2 cores, from `topo.txt`) |
| AWS-LC 1.16.2 (ChaCha20-Poly1305, AVX2) | 3.17 / 12.1 / 15.8 | 16.8 | - |
| RustCrypto chacha20poly1305 0.11 | 0.34 / 2.41 / 4.68 | 4.66 | - |
| ring AES-256-GCM (reference) | 6.4 / 21.5 / 27.4 | 26.7 | - |
| AWS-LC AES-256-GCM (reference) | 4.0 / 16.8 / 24.2 | 23.1 | - |

At 1420 B the crypto for 10 Gbit/s costs about 0.6 core per end. AES-GCM is 1.6 times faster
here, but WireGuard's transport is ChaCha20-Poly1305 by protocol, with no cipher agility
([whitepaper §1, §5.4](https://www.wireguard.com/papers/wireguard.pdf)). AES-GCM would be a
protocol fork and is not an avenue. RustCrypto is 3.5 times slower than the C backends: the
browser peer (D457) will have a lower ceiling than native, for a reason the browser platform
imposes.

### 3.5 Where the cores go

`perf record -F 999 --call-graph fp` on both engines, at the 8-flow ceiling (6.2 Gbit/s), frame-
pointer build. [kit/classify.py](kit/classify.py) walks each stack from the leaf and charges a
sample to the first stage it meets, so kernel work done inside a syscall counts as that
syscall's stage. Share of each engine's samples:

| stage | sender | receiver |
|---|---|---|
| AEAD (ChaCha20-Poly1305) | 46.0% | 43.7% |
| device and packet logic (GotaTun code outside crypto) | 11.9% | 15.5% |
| allocator (malloc/free) | 7.3% | 5.8% |
| page faults with page zeroing | 3.4% | 5.9% |
| munmap/madvise (TLB shootdown IPIs) | 0.1% | 1.4% |
| TUN read / TUN write syscalls (incl. inner stack) | 3.3% / 3.2% | 0.2% / 4.4% |
| UDP send / receive syscalls (incl. veth) | 5.3% / 0.4% | 0.9% / 4.4% |
| GRO coalesce (user) | 0.1% | 4.0% |
| checksum (user) | 2.6% | 0.1% |
| scheduler, futex, epoll, async runtime | 10.0% | 8.5% |
| crypto dispatch and ordering | 1.1% | 1.7% |

The AWS-LC build gives the same split within 1-3 points. AEAD shows a larger share here than on
a whole core: SMT siblings slow each other (2.2), and AEAD is the longest-running code.

Three things are clear:

1. **The syscall share is small.** TUN and UDP syscalls together, including the kernel copies,
   are 8.6-9.9% per end. io_uring, AF_XDP and zero-copy sends can only win from this share.
2. **Memory management costs 11-13% per end.** On the receiver: allocator 5.8%, page faults
   that zero fresh pages 5.9%, munmap TLB shootdowns 1.4%. Memory goes back to the kernel and
   gets faulted in again under load.
3. **Device logic is the largest share that is not crypto:** 12-16%.

**A rough bound.** On one whole core, one end costs about 0.18 core·s per Gbit (5.5 Gbit/s at
100%). AEAD is 0.06 of that (16.3-17.1 Gbit/s per core). If the remaining 0.12 core·s/Gbit ran
strictly in series, one pipeline would cap at about 8.4 Gbit/s per end, however many crypto
workers it has. The real pipeline overlaps some stages (TUN reading against UDP sending), so the
true cap is somewhat higher. It is still below 10 Gbit/s at MTU 1420 on this CPU.

## 4. Avenues, ranked

The ranking weighs expected gain toward 10 Gbit/s, evidence and cost. Gains are per end unless
stated otherwise.

| rank | avenue | evidence | expected gain | cost and risk | needs owner? |
|---|---|---|---|---|---|
| 1 | **A 10G-capable rig** | 2.1-2.2: nothing we have can show it | none by itself; it unblocks every number above 7 Gbit/s | host change | yes (Q1) |
| 2 | **Several pipelines per device ("lanes")**: multi-queue TUN, one UDP socket per lane, stable flow-to-lane mapping, a bound across lanes (J1230 follow-up) | two tunnels on the same CPUs +17% (3.2); J1230 receive lanes +7-11% on 3 Gbit/s virtio; the Netdev 0x18 paper reaches 90 Gbit/s only with one core per tunnel | the only structural way past one pipeline's ~8-9 Gbit/s bound; near-linear in cores if the lanes share nothing | high: J1230 lanes failed p99 and CPU keep rules; the `tun` crate rejects multi-queue, so the TUN adapter is a foundational choice | yes (Q2) |
| 3 | **Cut memory churn**: keep packet buffers allocated under load, never fault pages in on the hot path | 11-13% of samples in the glibc build (3.5); mimalloc +8-9% (section 6), already in the static product build (#522) | done for static Linux builds; any remainder under mimalloc is unmeasured | low; the D331 release on idle must stay | no |
| 4 | **Cut device and packet logic**: hot paths in `handle_incoming`, `send_many`, peer lookup, checksum, GRO coalesce with offsets instead of copies (the "keep offsets inside GRO reads" idea) | 12-16% device logic + 4% GRO + 2.6% checksum (3.5); a published +5% for the offsets change ([source](https://tailscale.com/blog/making-tailscale-faster)) | 5-10% | medium; ordinary profiling work in our fork | no |
| 5 | **Jumbo tunnel MTU on paths that allow it** | MTU 8920: 9.0 Gbit/s, +44%, CPU s/Gbit -31% (3.3) | +30-45% where the underlay carries jumbo frames; none elsewhere | product change: per-path MTU discovery, mixed-MTU meshes | yes (Q3) |
| 6 | **Multi-buffer SIMD ChaCha20-Poly1305 (AVX-512)** | the AEAD share is 34% of a whole core. Zen 2 has no AVX-512. Published: the 16-block AVX-512 kernel ChaCha doubled speed on Zen 5, 5.2 -> 10.2 GB/s ([LWN](https://lwn.net/Articles/1102956/)); VPP with intel-ipsec-mb AVX-512 did 10.5 Gbit/s on one core at 1420 B, against 5.3 for kernel WG on that box ([Intel guide](https://builders.intel.com/docs/networkbuilders/intel-avx-512-and-intel-qat-accelerate-wireguard-processing-with-intel-xeon-d-2700-processor-technology-guide-1647024663.pdf)) | at most about 15-20% on AVX-512 CPUs (halving a third); 0 on Zen 2 and Apple | a second crypto library is foundational; needs an AVX-512 host to measure | yes (Q4) |
| 7 | **Parallel crypto with ordered delivery** | already shipped (`device/parallel_crypto.rs`): +25% against one worker (3.3) | nothing more until lanes exist; then it scales per lane | - | no |
| 8 | **Larger GSO/GRO batches** | TSO off -58%, so batching is essential and on. RX batch 128: +2% (3.3). The kernel caps a TUN superframe at 64 KiB | about 2% | low | no |
| 9 | **io_uring (registered buffers, multishot) for TUN and UDP** | syscall share 8.6-9.9% (3.5). No published io_uring-vs-recvmmsg UDP number was found; `SEND_ZC` was 5-10% *slower* for 1200 B UDP ([LKML](https://lkml.indiana.edu/2502.2/02077.html)) | ≤ 5% | high; runtime foundation | yes (Q5) |
| 10 | **Zero-copy and in-place crypto** | crypto is already in place (`seal_in_place`). The remaining copies are kernel copies inside syscalls (~6% `rep_movs` per end). UDP `MSG_ZEROCOPY` pays off only above ~10 KB per send ([kernel doc](https://docs.kernel.org/networking/msg_zerocopy.html)) | ≤ 3% | medium | no |
| 11 | **AF_XDP for the UDP side** | UDP receive + send syscalls are ≤ 5.7% per end here. veth zero-copy was only an RFC; copy mode on veth reached 480 Kpps at 1300 B ([netdev](https://lists.openwall.net/netdev/2023/08/03/308)) | ≤ 5% on this path; unknown on a real NIC | very high: a new Linux data plane and a BPF stack choice; no macOS twin | yes (Q5) |
| 12 | **CPU pinning and RSS** | hard-pinning crypto workers: -17% (3.3). RSS needs a real NIC and one UDP flow per lane (rank 2) | negative as a knob alone; useful only with lanes on a NIC | - | no |

**The J1140 send limit, revisited.** It was not re-measured. Its problem (GotaTun bulk filling
the NIC's `fq` qdisc) exists only on a real NIC path. A veth has no NIC qdisc, and J1140 already
found "no gain, small cost" on the single-host rig (finding 6). It must be re-measured on the
10G rig of Q1 if that rig has real NICs.

## 5. Questions for the owner

Each question gives two options and a recommendation. The rig and the library questions are
foundational, so they are yours. Prior decisions checked: D331 (send buffer, idle release),
D336/D457 (crypto library: ring now, AWS-LC next), D348 (pinned holds), D456 (GotaTun only),
#522 (mimalloc in static builds), J1140 (send limit NO-SHIP), J1230 (lanes failed the keep rule).
None of them decides the questions below.

**Q1. Which rig should show 10 Gbit/s?**
Today no host can. The perf VM has 3 physical cores. One tunnel needs about 2 physical cores per
end, plus a core for the load generator: at least 5-6 quiet physical cores.
- (a) A quiet host with at least 8 physical cores (bare metal, or a larger reserved VM on a
  host with the cores), two namespaces on a veth. Same method as this study. Cheap if a host
  exists. It cannot test NIC features (RSS, NIC UDP segmentation, AF_XDP, the J1140 qdisc).
- (b) Two machines with 25G NICs and a direct cable. Tests the real NIC path, as Tailscale did
  for its 13 Gbit/s result (Mellanox ConnectX-5, 25G DAC, i5-12400;
  [source](https://tailscale.com/blog/more-throughput)). Costs hardware.
- **Recommendation: (a) first.** Every avenue ranked 2-8 shows up on a veth. Buy (b) only if
  AF_XDP, RSS or the J1140 limit become the next question.

**Q2. May a job build a lanes prototype (several pipelines per device) and measure it on the
new rig?**
Lanes are the only structural path past one pipeline's bound. J1230's lanes gained 7-11% on
3 Gbit/s virtio, but failed the keep rule: CUBIC p99 rose, because each outer flow got its own
`fq` allowance, and the receiver spent 20% more CPU per Gbit. A multi-queue TUN needs a TUN
adapter that is not the current `tun` crate. That is a foundational choice.
- (a) Yes: a prototype with a byte bound shared across lanes. A job measures throughput at 1, 2
  and 4 cores per end, and p99 and CPU per Gbit. It compares TUN adapter options and brings the
  adapter choice back to you.
- (b) No: stay with one pipeline and take only per-packet cuts (ranks 3-4). That gives about
  +10-20% per core, which is not enough for 10 Gbit/s at MTU 1420.
- **Recommendation: (a), after Q1.** On this 3-core VM, lanes cannot show their scaling.

**Q3. Should the mesh use a larger tunnel MTU where the path allows it?**
Measured: MTU 8920 gives 9.0 Gbit/s against 6.2 (+44%) on the same core. Many 10G LANs enable
jumbo frames. Most internet paths and Wi-Fi do not. It needs per-path MTU discovery and care
with mixed paths and roaming.
- (a) A study job: per-path MTU probing for mesh links, fall back to 1420, measure on the 10G rig.
- (b) Keep 1420 everywhere.
- **Recommendation: (a), as a later study.** It is the largest single gain measured, but only
  where the network allows it.

**Q4. May a job measure a multi-buffer ChaCha20-Poly1305 library on an AVX-512 host?**
On Zen 2 (this VM) there is nothing to gain: ring and AWS-LC already run AVX2 code at 16 Gbit/s
per core. On AVX-512 CPUs (Intel since Rocket Lake, AMD Zen 4 and 5), published 16-block code
doubles ChaCha speed. That could cut the crypto third roughly in half. A second crypto library
is foundational, and it must stay post-quantum-neutral (transport AEAD only).
- (a) Yes, once an AVX-512 host is in the rig (Q1).
- (b) Defer until lanes exist.
- **Recommendation: (b).** At most 15-20%, only on some CPUs, for a new C library.

**Q5. Should io_uring and AF_XDP leave the 10 Gbit/s plan?**
Their whole target, the syscall share, is 8.6-9.9% per end here. AF_XDP is also a new data plane
with no macOS twin.
- (a) Drop both from the 10 Gbit/s plan. Revisit only if a profile on the new rig shows syscalls
  above about 20%.
- (b) Spike io_uring now anyway.
- **Recommendation: (a).**

## 6. Allocator A/B (hold 3, measurement only)

The glibc build spends 11-13% of each end in memory management (3.5). gotatun-cli already builds
with `mimalloc` or `jemalloc`; the same pin, ring backend, 8 flows, CUBIC (r1 / r2):

| allocator | one core + SMT per end: Gbit/s, CPU s/Gbit | one whole core per end: Gbit/s, CPU s/Gbit |
|---|---|---|
| glibc malloc (the build used everywhere above) | 6.20 / 6.25, 0.54 | 5.52 / 5.52, 0.35 |
| mimalloc | 6.75 / 6.75 (+8.4%), 0.51 | 5.93 / 6.09 (+9.0%), 0.33 |
| jemalloc | 6.61 / 6.57 (+5.8%), 0.52 | 6.02 / 6.03 (+9.2%), 0.33 |

The static (musl) product build already uses mimalloc for every role, the GotaTun engine
included (#522, owner decision 2026-11-16; `crates/infraternal/src/main.rs`). So the shipped
Linux engine sits on the mimalloc row, and there is no new allocator question. glibc and macOS
builds use the C library's allocator. Whether memory churn remains under mimalloc was not
profiled.

## 7. Reproduce

On the perf VM, as `claude`, with the tools from nixpkgs on PATH (iperf3, wireguard-tools,
perf, ethtool):

```sh
perf-run --root --out ~/j1970/pr -- kit/run-all.sh ~/j1970/out1               # AEAD + plan-main + plan-prof
perf-run --root --out ~/j1970/pr -- kit/run-plan.sh kit/plan-2.txt ~/j1970/out2
perf-run --root --out ~/j1970/pr -- kit/run-plan.sh kit/plan-3.txt ~/j1970/out3
perf-run --root --out ~/j1970/pr -- kit/topo.sh
```

Plans come from `kit/mkplan.py`, `kit/mkplan2.py` and `kit/mkplan3.py`. Raw rows are in
[results/](results/). Binary sha256 (after `patchelf` set the system loader): see
`results/binaries.txt`.

## 8. Limits of this study

- One VM with three physical cores. Nothing here measures two or more whole cores per end.
- No latency probe ran. This study is about throughput. Loaded p99 numbers for the same pin are
  in J1860 (`research/gotatun-harness/results/backup01-2026-12-05-summary.md`).
- veth only. No NIC, no RSS, no NIC offloads, no qdisc.
- `perf` in a VM samples by CPU clock, not by hardware counters.
