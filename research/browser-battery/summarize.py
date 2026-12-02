#!/usr/bin/env python3
"""Summarize independent sample windows. Missing or lost counters stay unavailable."""

import argparse
import json
from collections import defaultdict
from statistics import median


def cpu_delta(before, after, names):
    """Attribute matched process CPU time. A missing or restarted process has no valid delta."""
    old = {p["id"]: p for p in before}
    by_role = defaultdict(float)
    main = 0
    workers = 0
    has_main = False
    has_workers = False
    for process in after:
        prior = old.get(process["id"])
        if prior is None or prior["type"] != process["type"]:
            continue
        role = process["type"].lower()
        if role == "network.mojom.networkservice":
            role = "network"
        by_role[role] += process["cpuTime"] - prior["cpuTime"]
        for tid, thread in process["threads"].items():
            previous = prior["threads"].get(tid)
            if previous is None or previous["name"] != thread["name"]:
                continue
            delta = thread["slices"] - previous["slices"]
            name = names.get(f"{process['id']}:{tid}", thread["name"])
            if name in {"CrRendererMain", "GeckoMain"}:
                has_main = True
                main += delta
            if "Worker" in name and ("Dedicated" in name or "Service" in name):
                has_workers = True
                workers += delta
    return by_role, main if has_main else None, workers if has_workers else None


def metrics(row):
    """Normalize by elapsed wall time. Scheduler switch-ins and JavaScript tasks are distinct."""
    seconds = row["elapsed"] / 1000
    trace = row["recording"]
    cpu, main, worker = cpu_delta(row["processBefore"], row["processAfter"], trace["threads"])
    counters = defaultdict(int)
    main_trace = False
    for thread, name in trace["threads"].items():
        if name == "CrRendererMain":
            main_trace = True
            for key, value in trace["counts"].get(thread, {}).items():
                counters[key] += value
    trace_seconds = trace.get("seconds", seconds)
    use_trace = main_trace and trace.get("dataLoss") is False and trace_seconds > 0
    wire = defaultdict(int)
    for opcode, after in row["wireAfter"].items():
        prior = row["wireBefore"].get(opcode, {})
        for key, value in after.items():
            wire[key] += value - prior.get(key, 0)
    traffic = None
    if row.get("trafficAfter") is not None:
        traffic = {key: value - row["trafficBefore"][key] for key, value in row["trafficAfter"].items()}
    renderers = [p for p in row["processAfter"] if p["type"].lower() == "renderer"]
    pss = [p.get("pssKiB") for p in renderers]
    return {
        "renderer_pct": 100 * cpu["renderer"] / seconds if "renderer" in cpu else None,
        "gpu_pct": 100 * cpu["gpu"] / seconds if "gpu" in cpu else None,
        "network_pct": 100 * cpu["network"] / seconds if "network" in cpu else None,
        "main_switch_s": main / seconds if main is not None else None,
        "worker_switch_s": worker / seconds if worker is not None else None,
        "main_tasks_s": (counters["RunTask"] or counters["ThreadControllerImpl::RunTask"]) / trace_seconds if use_trace else None,
        "timer_s": counters["TimerFire"] / trace_seconds if use_trace else None,
        "raf_s": counters["FireAnimationFrame"] / trace_seconds if use_trace else None,
        "present_s": trace["browserEvents"].get("Display::FrameDisplayed", 0) / trace_seconds if use_trace else None,
        "ws_frames_min": wire["frames"] * 60 / seconds,
        "ws_bytes_min": (wire["payloadBytes"] + wire["framingBytes"]) * 60 / seconds,
        "all_bytes_min": (traffic["bytesToBrowser"] + traffic["bytesFromBrowser"]) * 60 / seconds if traffic else None,
        "bursts_min": traffic["bursts"] * 60 / seconds if traffic else None,
        "heap_mib": (row["heapAfter"] - row["heapBefore"]) / 1024**2 if "heapAfter" in row else None,
        "end_renderer_pss_mib": sum(pss) / 1024 if pss and all(value is not None for value in pss) else None,
    }


def show(samples):
    """Print one table per browser. Cells show the median and the observed range."""
    for browser, states in samples.items():
        print(f"\n### {browser}\n")
        fields = tuple(next(iter(states.values()))[0])
        print("| State | n | " + " | ".join(fields) + " |")
        print("|" + "|".join("---" for _ in range(len(fields) + 2)) + "|")
        for state, rows in states.items():
            cells = []
            for field in fields:
                values = [x[field] for x in rows if x[field] is not None]
                if len(values) == 1:
                    cells.append(f"{values[0]:.3f}")
                elif values:
                    cells.append(f"{median(values):.3f} ({min(values):.3f}–{max(values):.3f})")
                else:
                    cells.append("—")
            print(f"| {state} | {len(rows)} | " + " | ".join(cells) + " |")


def main():
    """Read JSON Lines from one or more raw evidence files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()
    samples = defaultdict(lambda: defaultdict(list))
    for path in args.files:
        with open(path, encoding="utf-8") as source:
            for line in source:
                row = json.loads(line)
                if row.get("failed"):
                    print(f"Excluded {row['state']} trial {row['trial']} ({row['kind']}).")
                    continue
                label = row["browser"] + (f" ({row['platform']})" if row.get("platform") else "")
                samples[label][row["state"]].append(metrics(row))
    show(samples)


if __name__ == "__main__":
    main()
