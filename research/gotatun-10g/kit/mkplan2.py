# SPDX-License-Identifier: AGPL-3.0-only
"""Second J1970 plan (#787): diagnostics that need no engine change.

- MTU sweep: crypto cost grows with bytes, most other costs with packets or superframes, so
  throughput against MTU splits the two.
- Two tunnels side by side, 1 CPU per engine, against one tunnel with 2 CPUs per engine: the
  same 4 engine CPUs. If two tunnels carry much more, one device's pipeline is the limit.
- Crypto workers pinned one per CPU.
Every cell twice, second pass reversed.
"""
B = "/home/claude/j1970/bin/gotatun-ring"
L = ("1,2", "3,4", "5", "0")
cells = [
    ("ring-p8", "engine", L, 8, "-"),
    ("ring-2tun-1+1-p8", "engine2", ("1/2", "3/4", "5", "0"), 8, "-"),
    ("ring-1tun-1+1-p8", "engine", ("1", "3", "5", "0"), 8, "-"),
    ("ring-mtu1420-ul9000-p8", "engine", L, 8, "BENCH_ULMTU=9000"),
    ("ring-mtu4000-p8", "engine", L, 8, "BENCH_ULMTU=9000 BENCH_MTU=4000"),
    ("ring-mtu8920-p8", "engine", L, 8, "BENCH_ULMTU=9000 BENCH_MTU=8920"),
    ("ring-mtu8920-1+1-p8", "engine", ("1", "3", "5", "0"), 8, "BENCH_ULMTU=9000 BENCH_MTU=8920"),
    ("ring-pinned-p8", "engine", L, 8, "GOTATUN_BENCH_CRYPTO_CPUS=1,2"),
    ("ring-rxbatch128-p8", "engine", L, 8, "GOTATUN_BENCH_UDP_RX_BATCH=128"),
]
def row(rid, c):
    _, arm, (a, b, s, cl), f, env = c
    return f"{rid} | {arm} | {B} | {a} | {b} | {s} | {cl} | {f} | cubic | 20 | {env} | -\n"
with open("plan-2.txt", "w") as out:
    for c in cells:
        out.write(row(c[0] + "-r1", c))
    for c in reversed(cells):
        out.write(row(c[0] + "-r2", c))
