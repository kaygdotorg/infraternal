# Second host: the same four arms on compute01 (J1860, #260)

**compute01, indicative.** infraternal-dev-01-compute01 is a shared build VM (Intel i9-9900K, 16 vCPUs): unlike backup01 in CPU
vendor, core count and load. Its load average was 20 to 55 during the main run and 51 to 73 during the recheck, from other
jobs' gates. Read only the direction; the absolute Gbit/s is about a sixth of backup01's. Same binaries as
[backup01-2026-12-05](backup01-2026-12-05-summary.md) (same sha256), tools from nixpkgs (`nix shell`), CPUs A=0,1 B=2,3,
iperf3 server 4, client 5, probe 6.

**What the harness shows here.** The same ranking as on backup01 and the J1371 kit: the fork far ahead of stock `7e93838` on
throughput (1.8 to 3.5 times) and CPU per Gbit (31 to 42% of stock), 1 idle wakeup per second against 17 to 18. Kernel WireGuard is a fixture
limit on one VM, as on backup01.

**Pin against sync.** The main run (2 holds) put `sync` 10 to 14% below `pin` in three cells, beyond the A/A floor. The load
moved from 20 to 55 inside that run. A focused recheck with 4 holds, 1 flow, CUBIC and BBR (`compute01-2026-12-05-recheck-runs.csv`)
found `sync` level with `pin`: Gbit/s −0.1% in both cells, CPU per Gbit +1.2% and +0.8%, all inside the floor. The quiet
backup01 run, which is the one to trust, found no difference either. The earlier gap was load drift, not the sync.

## Main run (4 arms, 2 holds of 15 s)

date: 2026-12-05T16:48:24Z  host: infraternal-dev-01-compute01  kernel: 6.12.115+deb13.1-amd64  
cpu: Intel(R) Core(TM) i9-9900K CPU @ 3.60GHz  online: 16  
governor: n/a  
rmem_max: 212992  wmem_max: 212992  netdev_max_backlog: 1000  
loadavg at start: 26.08 26.88 31.79 28/885 2104116  
cpus: A=0,1 B=2,3 iperf-server=4 iperf-client=5 rr-probe=6  
run: holds=2 secs=15 idle=5 flows=[1 8] cc=[cubic bbr] delay=0ms loss=0% mtu=1420 rr=64B/20ms  
tools: iperf 3.21 (cJSON 1.7.15); wireguard-tools v1.0.20260223  
veth offloads: tcp-segmentation-offload: on generic-segmentation-offload: on generic-receive-offload: off rx-gro-hw: off [fixed] rx-gro-list: off   
arm pin: /root/j1860/bin/gotatun-pin sha256=b7fcab6fcc5e2803 gotatun-cli 0.10.3  
arm sync: /root/j1860/bin/gotatun-sync sha256=3bed5773ef2c3057 gotatun-cli 0.11.0  
arm upstream: /root/j1860/bin/gotatun-upstream sha256=60490f18fb5fe4a5 gotatun-cli 0.11.0  
arm kernel: kernel wireguard

### A/A noise floor (largest gap between the two runs of one hold, %)

| cell | Gbit/s | p99 | CPU s/Gbit |
|---|---|---|---|
| bbr 1 flows | 6.5 | 59.3 | 4.8 |
| bbr 8 flows | 8.4 | 110.8 | 8.8 |
| cubic 1 flows | 7.0 | 5.8 | 10.8 |
| cubic 8 flows | 24.7 | 34.0 | 19.3 |

### Results (median over holds; delta = paired, against the first arm; `=` = within noise)

| cell | arm | Gbit/s (min-max) | Δ | p50 ms | p99 ms | Δ | CPU s/Gbit | Δ | RSS MiB | wakeups/s | lost % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bbr 1 fl | pin | 0.91 (0.81-1.00) |  | 9.54 | 66.89 |  | 1.645 |  | 20 | 1 | 0.00 |
| bbr 1 fl | sync | 0.79 (0.63-0.94) | -14.2% | 10.58 | 94.47 | +34.2% = | 1.819 | +10.2% | 20 | 1 | 0.00 |
| bbr 1 fl | upstream | 0.28 (0.26-0.30) | -69.0% | 16.38 | 238.24 | +253.7% | 5.291 | +221.8% | 18 | 17 | 0.00 |
| bbr 1 fl | kernel | 0.73 (0.70-0.77) | -18.9% | 3.75 | 46.97 | -27.1% = | n/a |  | n/a | n/a | 0.00 |
| bbr 8 fl | pin | 1.14 (1.10-1.18) |  | 21.38 | 112.07 |  | 1.599 |  | 31 | 1 | 0.00 |
| bbr 8 fl | sync | 1.00 (0.96-1.03) | -12.4% | 22.58 | 119.92 | +6.9% = | 1.731 | +8.5% = | 29 | 1 | 0.00 |
| bbr 8 fl | upstream | 0.33 (0.31-0.35) | -70.6% | 20.93 | 248.77 | +121.8% | 5.004 | +213.8% | 19 | 17 | 0.00 |
| bbr 8 fl | kernel | 0.88 (0.82-0.95) | -22.1% | 11.92 | 57.99 | -47.9% = | n/a |  | n/a | n/a | 0.00 |
| cubic 1 fl | pin | 0.69 (0.54-0.85) |  | 4.43 | 38.96 |  | 1.725 |  | 16 | 1 | 0.00 |
| cubic 1 fl | sync | 0.60 (0.58-0.61) | -9.9% | 5.00 | 62.87 | +66.2% | 1.736 | +2.0% = | 15 | 1 | 0.00 |
| cubic 1 fl | upstream | 0.38 (0.22-0.55) | -47.8% | 4.50 | 45.15 | +9.9% | 4.095 | +133.2% | 13 | 17 | 0.00 |
| cubic 1 fl | kernel | 1.04 (0.91-1.17) | +53.2% | 4.09 | 21.81 | -45.5% | n/a |  | n/a | n/a | 0.00 |
| cubic 8 fl | pin | 0.77 (0.75-0.79) |  | 8.16 | 59.39 |  | 1.820 |  | 22 | 1 | 0.00 |
| cubic 8 fl | sync | 0.68 (0.64-0.72) | -11.3% = | 8.74 | 68.60 | +17.8% = | 2.005 | +10.3% = | 23 | 1 | 0.00 |
| cubic 8 fl | upstream | 0.22 (0.20-0.23) | -71.9% | 9.85 | 80.08 | +40.3% | 6.096 | +235.5% | 14 | 18 | 0.00 |
| cubic 8 fl | kernel | 0.92 (0.90-0.95) | +20.0% = | 10.29 | 100.91 | +80.3% | n/a |  | n/a | n/a | 0.00 |

holds per cell: 2 paired (A B B A); A/A holds: 2. `?` = no A/A data, so no noise verdict.

## Recheck (pin and sync, 4 holds of 10 s, 1 flow)

### A/A noise floor (largest gap between the two runs of one hold, %)

| cell | Gbit/s | p99 | CPU s/Gbit |
|---|---|---|---|
| bbr 1 flows | 15.5 | 36.9 | 10.7 |
| cubic 1 flows | 17.2 | 57.1 | 6.0 |

### Results (median over holds; delta = paired, against the first arm; `=` = within noise)

| cell | arm | Gbit/s (min-max) | Δ | p50 ms | p99 ms | Δ | CPU s/Gbit | Δ | RSS MiB | wakeups/s | lost % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bbr 1 fl | pin | 0.78 (0.72-0.95) |  | 12.31 | 132.61 |  | 1.730 |  | 21 | 1 | 0.00 |
| bbr 1 fl | sync | 0.81 (0.76-0.92) | -0.1% = | 11.43 | 85.73 | -35.0% = | 1.694 | +1.2% = | 20 | 1 | 0.00 |
| cubic 1 fl | pin | 0.52 (0.49-0.56) |  | 5.80 | 72.50 |  | 1.827 |  | 16 | 1 | 0.00 |
| cubic 1 fl | sync | 0.52 (0.48-0.56) | -0.1% = | 5.48 | 67.43 | -12.7% = | 1.910 | +0.8% = | 15 | 1 | 0.00 |

holds per cell: 4 paired (A B B A); A/A holds: 4. `?` = no A/A data, so no noise verdict.
