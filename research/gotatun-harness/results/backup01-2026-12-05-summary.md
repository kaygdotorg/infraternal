# Sync A/B: fork pin `cfb799f3` vs fork synced onto upstream `7e93838` (`2b1325f`), with stock `7e93838` and kernel WireGuard

**backup01, quiet** (J1860, #260). infraternal-perf-01-backup01 (6 vCPUs on a Ryzen 7 3700X host), held through the perf-VM
lock for the whole run (`perf-run --root`; 53 min, steal 157 of 1.9 M jiffies). 4 arms, 4 cells, 3 holds of 20 s: 120 runs, the
first 24 are the A/A series of the pin. The harness ran in its own systemd scope with `AllowedCPUs=0-5`, because `perf.slice`
now allows only CPUs 1–3; engines A=1,2 B=3,4, iperf3 server 5, client and probe 0 (the J1170 layout).

All three GotaTun binaries were built the same way on one host: `cargo build --locked --release -p gotatun-cli
--no-default-features --features ring`, glibc, the system allocator, no launcher. The ELF interpreter was then set to the
system loader with `patchelf` so they run outside Nix. `upstream` is stock `7e93838` (0.11.0), not the 0.10.3 release.

**Verdict for the pin bump:** `sync` is level with `pin`. Throughput, p99 and CPU per Gbit stay inside the A/A floor in
every cell. The one call beyond the floor is BBR 1-flow CPU per Gbit, −2.0% against a 0.8% floor, which is a gain. RSS and idle
wakeups are the same.

**Reading the reference rows.** `upstream` is stock GotaTun on today's `main`: the fork moves 2.4–2.8× as much with about a
third of the CPU per Gbit. On one VM the kernel row is a fixture limit, not a ranking (see the upstream page §3.1): its crypto
runs in softirq on the same 6 CPUs as both endpoints and iperf3, and it cannot be pinned.

**Against the J1371 kit (J1851, same VM, the same day, not interleaved).** Direction agrees on every metric both measure.
Fork `cfb799f3`, 1 / 8 flows CUBIC: kit 6.26 / 6.16 Gbit/s, this harness 5.98 / 6.22. Upstream: kit 2.39 / 2.08 (v0.10.3,
musl + mimalloc), here 2.47 / 2.31 (`7e93838`, glibc). Kernel: kit 2.89 / 2.90, here 2.75 / 2.74. Loaded p99, fork 1 / 8 flows:
kit 4.19 / 4.76 ms, here 3.79 / 5.41 ms. Idle wakeups: fork 0.6 against 1 per second, upstream 17.2 against 16. The builds
differ (the kit uses static musl, mimalloc and the product launcher), so the absolute rows are not expected to match.

date: 2026-12-05T15:51:44Z  host: infraternal-perf-01-backup01  kernel: 6.12.113+deb13-amd64  
cpu: AMD Ryzen 7 3700X 8-Core Processor  online: 6  
governor: n/a  
rmem_max: 212992  wmem_max: 212992  netdev_max_backlog: 1000  
loadavg at start: 2.45 3.02 2.83 1/240 1799554  
cpus: A=1,2 B=3,4 iperf-server=5 iperf-client=0 rr-probe=0  
run: holds=3 secs=20 idle=5 flows=[1 8] cc=[cubic bbr] delay=0ms loss=0% mtu=1420 rr=64B/20ms  
tools: iperf 3.21 (cJSON 1.7.15); wireguard-tools v1.0.20260223  
veth offloads: tcp-segmentation-offload: on generic-segmentation-offload: on generic-receive-offload: off rx-gro-hw: off [fixed] rx-gro-list: off   
arm pin: /home/claude/j1860/bin/gotatun-pin sha256=b7fcab6fcc5e2803 gotatun-cli 0.10.3  
arm sync: /home/claude/j1860/bin/gotatun-sync sha256=3bed5773ef2c3057 gotatun-cli 0.11.0  
arm upstream: /home/claude/j1860/bin/gotatun-upstream sha256=60490f18fb5fe4a5 gotatun-cli 0.11.0  
arm kernel: kernel wireguard

### A/A noise floor (largest gap between the two runs of one hold, %)

| cell | Gbit/s | p99 | CPU s/Gbit |
|---|---|---|---|
| bbr 1 flows | 1.6 | 15.3 | 0.8 |
| bbr 8 flows | 0.5 | 7.7 | 1.1 |
| cubic 1 flows | 1.2 | 6.9 | 1.4 |
| cubic 8 flows | 1.0 | 7.3 | 0.8 |

### Results (median over holds; delta = paired, against the first arm; `=` = within noise)

| cell | arm | Gbit/s (min-max) | Δ | p50 ms | p99 ms | Δ | CPU s/Gbit | Δ | RSS MiB | wakeups/s | lost % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bbr 1 fl | pin | 5.70 (5.69-5.72) |  | 1.22 | 2.92 |  | 0.539 |  | 19 | 1 | 0.00 |
| bbr 1 fl | sync | 5.77 (5.70-5.78) | +1.3% = | 1.23 | 2.96 | +5.7% = | 0.530 | -2.0% | 20 | 1 | 0.00 |
| bbr 1 fl | upstream | 2.35 (2.34-2.36) | -58.8% | 1.01 | 1.47 | -50.9% | 1.634 | +202.4% | 59 | 16 | 0.00 |
| bbr 1 fl | kernel | 3.65 (3.61-4.51) | -36.0% | 1.00 | 3.28 | +5.7% = | n/a |  | n/a | n/a | 0.00 |
| bbr 8 fl | pin | 6.31 (6.27-6.35) |  | 4.66 | 8.21 |  | 0.547 |  | 30 | 1 | 0.00 |
| bbr 8 fl | sync | 6.29 (6.27-6.34) | -0.2% = | 4.57 | 7.98 | -3.3% = | 0.550 | -0.3% = | 29 | 1 | 0.00 |
| bbr 8 fl | upstream | 2.22 (2.21-2.22) | -64.9% | 6.89 | 36.18 | +340.9% | 1.697 | +209.4% | 73 | 16 | 0.00 |
| bbr 8 fl | kernel | 2.70 (2.68-2.86) | -57.5% | 3.35 | 4.82 | -41.3% | n/a |  | n/a | n/a | 0.00 |
| cubic 1 fl | pin | 5.98 (5.97-6.03) |  | 1.76 | 3.79 |  | 0.538 |  | 20 | 1 | 0.00 |
| cubic 1 fl | sync | 6.01 (5.96-6.02) | -0.2% = | 1.73 | 3.75 | -1.2% = | 0.532 | -1.1% = | 21 | 1 | 0.00 |
| cubic 1 fl | upstream | 2.47 (2.46-2.49) | -58.6% | 2.25 | 3.57 | -4.9% = | 1.560 | +190.2% | 64 | 16 | 0.00 |
| cubic 1 fl | kernel | 2.75 (2.75-2.94) | -54.0% | 2.38 | 4.71 | +21.7% | n/a |  | n/a | n/a | 0.00 |
| cubic 8 fl | pin | 6.22 (6.20-6.24) |  | 3.02 | 5.41 |  | 0.540 |  | 25 | 1 | 0.00 |
| cubic 8 fl | sync | 6.24 (6.21-6.24) | +0.4% = | 3.01 | 5.41 | -4.0% = | 0.541 | -0.4% = | 27 | 1 | 0.00 |
| cubic 8 fl | upstream | 2.31 (2.29-2.32) | -63.0% | 3.53 | 6.65 | +26.1% | 1.653 | +206.4% | 67 | 16 | 0.00 |
| cubic 8 fl | kernel | 2.74 (2.70-2.94) | -56.2% | 3.36 | 5.15 | -10.1% | n/a |  | n/a | n/a | 0.00 |

holds per cell: 3 paired (A B B A); A/A holds: 3. `?` = no A/A data, so no noise verdict.
