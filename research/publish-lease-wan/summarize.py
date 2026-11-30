"""Summarize J1469 fixture logs copied from the two build VMs."""

from collections import Counter
import json
import math
from pathlib import Path
import sys

CASES = ("healthy", "loss1", "loss5", "loss10", "delay100", "delay300")
DEADLINES = (2, 3, 5, 8)


def events(folder, stem):
    """Read fixture events while leaving diagnostic lines in the raw log."""
    with (folder / f"{stem}.log").open() as stream:
        return [json.loads(line) for line in stream if line.startswith('{"event":')]


def one(rows, event):
    """Require exactly one marker for the requested event."""
    marker, = (row for row in rows if row["event"] == event)
    return marker


def percentile(values, fraction):
    """Use the nearest rank and leave missing values blank."""
    if values:
        return round(sorted(values)[math.ceil(fraction * len(values)) - 1], 3)
    return None


def cost(folder, rows):
    """Normalize the healthy four-connection sample to one node-hour."""
    first, last = (one(rows, event) for event in ("window_start", "window_end"))
    scale = 3600 / (last["wall"] - first["wall"]) / len(DEADLINES)
    counters = {}
    for direction in ("tx", "rx"):
        delta = {unit: last["counters"][direction][unit] - first["counters"][direction][unit]
                 for unit in ("bytes", "packets")}
        counters[direction] = dict(ip_bytes_hour=round(delta["bytes"] * scale),
                                   with_fixture_udp_hour=round(
                                       (delta["bytes"] + delta["packets"] * 28) * scale
                                   ))
    server = events(folder, "server-healthy")
    start = one(server, "server_start")
    samples = [row for row in server if row["event"] == "server_cpu"]
    before, after = (
        min(samples, key=lambda row: abs(row["wall"] - marker["wall"]))
        for marker in (first, last)
    )
    server_scale = 3600 / (after["wall"] - before["wall"]) / len(DEADLINES)
    return dict(seconds=last["wall"] - first["wall"], counters=counters,
                client_cpu_seconds_hour=round(
                    sum(row["cpu_ns"] for row in rows if row["event"] == "client_cpu")
                    * scale / 1e9, 4),
                server_sample_offset_s=[round(before["wall"] - first["wall"], 3),
                                        round(after["wall"] - last["wall"], 3)],
                proxy_cpu_seconds_hour=round(
                    (after["proxy_ticks"] - before["proxy_ticks"])
                    * server_scale / start["ticks_per_second"], 4),
                origin_cpu_seconds_hour=round(
                    (after["origin_ticks"] - before["origin_ticks"])
                    * server_scale / start["ticks_per_second"], 4))


def steady(rows, deadline):
    """Count decisions and show the accepted latency tail for one deadline."""
    subset = [row for row in rows if row.get("deadline") == deadline]
    renewals = [row for row in subset if row["event"] == "renew"]
    latencies = [1000 * (row["done"] - row["sent"]) for row in renewals
                 if row["kind"] == "accepted"]
    assert renewals
    return dict(outcomes=dict(Counter(row["kind"] for row in renewals)),
                skipped=sum(row["event"] == "skipped_tick" for row in subset),
                p99_ms=percentile(latencies, 0.99), max_ms=percentile(latencies, 1),
                connects=one(subset, "client_cpu")["connects"])


def main(folder):
    """Emit one JSON report with the steady rows, cost, and all cut phases."""
    report = {}
    for name in CASES:
        rows = events(folder, f"client-{name}")
        duration = one(rows, "window_end")["wall"] - one(rows, "window_start")["wall"]
        if duration < 1800:
            raise ValueError(f"{name} sampled for only {duration:.2f} s")
        report[name] = {deadline: steady(rows, deadline) for deadline in DEADLINES}
        if name == "healthy":
            report["cost"] = cost(folder, rows)
    cuts = [row for row in events(folder, "client-outages") if row["event"] == "cut"]
    if len(cuts) != 36:
        raise ValueError(f"expected 36 cut results, got {len(cuts)}")
    report["cuts"] = cuts
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
