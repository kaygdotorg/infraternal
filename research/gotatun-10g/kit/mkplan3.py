# SPDX-License-Identifier: AGPL-3.0-only
"""Third J1970 plan (#787): allocator A/B (measurement only; the allocator is the owner's
choice). The receiver spends 12-14% of its samples in malloc/free, page faults with page
zeroing, and munmap TLB shootdowns. gotatun-cli already offers mimalloc and jemalloc features.
Every cell twice, second pass reversed.
"""
B = "/home/claude/j1970/bin"
cells = []
for name, lay in (("2+2", ("1,2", "3,4", "5", "0")), ("1+1", ("1", "3", "5", "0"))):
    for alloc in ("ring", "ring-mimalloc", "ring-jemalloc"):
        cells.append((f"{alloc}-{name}-p8", f"{B}/gotatun-{alloc}", lay))
def row(rid, c):
    _, b, (a, bb, s, cl) = c
    return f"{rid} | engine | {b} | {a} | {bb} | {s} | {cl} | 8 | cubic | 20 | - | -\n"
with open("plan-3.txt", "w") as out:
    for c in cells:
        out.write(row(c[0] + "-r1", c))
    for c in reversed(cells):
        out.write(row(c[0] + "-r2", c))
