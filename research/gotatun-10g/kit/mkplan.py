# SPDX-License-Identifier: AGPL-3.0-only
"""Writes the J1970 run plans for bench.sh (#787).

Main plan: every cell twice, the second pass in reverse order, so slow drift of the machine
shows up as a gap between the two runs of a cell instead of biasing one arm. Bin paths are
those on the perf VM under /home/claude/j1970/bin.
"""
B = "/home/claude/j1970/bin"
L = ("1,2", "3,4", "5", "0")  # engine A, engine B, iperf3 server, iperf3 client (J1170 layout)
S = 20
cells = [
    # id, arm, bin, (A, B, S, C), flows, cc, env
    ("plain-p1", "plain", "-", L, 1, "cubic", "-"),
    ("plain-p8", "plain", "-", L, 8, "cubic", "-"),
    ("plain-2cpu-p8", "plain", "-", ("1", "2", "4,5", "0,3"), 8, "cubic", "-"),
    ("ring-p1", "engine", f"{B}/gotatun-ring", L, 1, "cubic", "-"),
    ("ring-p8", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "-"),
    ("ring-bbr-p8", "engine", f"{B}/gotatun-ring", L, 8, "bbr", "-"),
    ("awslc-p1", "engine", f"{B}/gotatun-awslc", L, 1, "cubic", "-"),
    ("awslc-p8", "engine", f"{B}/gotatun-awslc", L, 8, "cubic", "-"),
    ("wggo-p1", "engine", f"{B}/wireguard-go", L, 1, "cubic", "-"),
    ("wggo-p8", "engine", f"{B}/wireguard-go", L, 8, "cubic", "-"),
    ("kernel-p1", "kernel", "kernel", L, 1, "cubic", "-"),
    ("kernel-p8", "kernel", "kernel", L, 8, "cubic", "-"),
    ("ring-1+1-p8", "engine", f"{B}/gotatun-ring", ("1", "3", "5", "0"), 8, "cubic", "-"),
    ("ring-2+2s-p8", "engine", f"{B}/gotatun-ring", ("1,2", "3,4", "0", "0"), 8, "cubic", "-"),
    ("ring-3+2s-p8", "engine", f"{B}/gotatun-ring", ("1,2,3", "4,5", "0", "0"), 8, "cubic", "-"),
    ("ring-2+3s-p8", "engine", f"{B}/gotatun-ring", ("1,2", "3,4,5", "0", "0"), 8, "cubic", "-"),
    ("ring-w1-p8", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "GOTATUN_BENCH_CRYPTO_WORKERS=1"),
    ("ring-forceworkers-p8", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "GOTATUN_DIAG_FORCE_WORKERS=1"),
    ("ring-forceinline-p8", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "GOTATUN_DIAG_FORCE_INLINE=1"),
    ("ring-notso-p8", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "GOTATUN_DIAG_DISABLE_TUN_GSO=1"),
]

def row(rid, c, prof="-"):
    _, arm, b, (a, bb, s, cl), f, cc, env = c
    return f"{rid} | {arm} | {b} | {a} | {bb} | {s} | {cl} | {f} | {cc} | {S} | {env} | {prof}\n"

with open("plan-main.txt", "w") as out:
    for c in cells:
        out.write(row(c[0] + "-r1", c))
    for c in reversed(cells):
        out.write(row(c[0] + "-r2", c))

fp = f"{B}/gotatun-ring-fp"
with open("plan-prof.txt", "w") as out:
    out.write(row("prof-ring-fp-p8", ("", "engine", fp, L, 8, "cubic", "-"), "perf"))
    out.write(row("prof-ring-fp-p1", ("", "engine", fp, L, 1, "cubic", "-"), "perf"))
    out.write(row("prof-awslc-p8", ("", "engine", f"{B}/gotatun-awslc", L, 8, "cubic", "-"), "perf"))
    out.write(row("queues-ring-p8", ("", "engine", f"{B}/gotatun-ring", L, 8, "cubic", "GOTATUN_DIAG_QUEUES=1000")))
