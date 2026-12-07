#!/usr/bin/env python3
"""Measure D260 summary replacement and search on one SQLite FTS5 node."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import resource
import sqlite3
from statistics import median
from time import perf_counter, process_time


MACHINES = 1_000
GROUPS = 112
QUERY_COUNT = 500
MIXED_REPLACEMENTS = 100
SERVICES = ("scheduler", "worker", "storage", "gateway")
MESSAGES = (
    "queue deadline exceeded while waiting for available capacity",
    "request timed out after upstream connection retry",
    "disk pressure crossed the warning threshold during checkpoint",
    "service restarted after a temporary resource error",
)


def groups(machine, revision):
    """Generate bounded, source-safe groups with varied text and no host data."""
    for group in range(GROUPS):
        service = SERVICES[(machine + group) % len(SERVICES)]
        detail = hashlib.shake_256(f"{machine}-{group}-{revision}".encode()).hexdigest(190)
        yield (machine * GROUPS + group, machine, service, f"{MESSAGES[group % 4]} {detail}")


def open_store(path):
    """Open the database and cap this connection's page cache to 2 MiB."""
    db = sqlite3.connect(path)
    db.execute("PRAGMA cache_size = -2048")
    return db


def ingest(db, machines, revision):
    """Commit one complete snapshot per machine so readers see whole snapshots."""
    for machine in machines:
        with db:
            db.execute("DELETE FROM summary WHERE rowid BETWEEN ? AND ?",
                       (machine * GROUPS, (machine + 1) * GROUPS - 1))
            db.executemany("INSERT INTO summary(rowid, machine, service, detail) VALUES (?, ?, ?, ?)",
                           groups(machine, revision))


def search(path):
    """Time deployment-wide and machine-scoped searches during writes."""
    sql = "SELECT machine, service, detail FROM summary WHERE summary MATCH ? LIMIT 20"
    scoped_sql = """SELECT machine, service, detail FROM summary
                    WHERE summary MATCH ? AND rowid BETWEEN ? AND ? LIMIT 20"""
    durations = {"all_machines": [], "one_machine": []}
    with open_store(path) as db:
        for index in range(QUERY_COUNT * 2):
            term = ("checkpoint", "request retry", "schedul*", "unmatched")[(index // 2) % 4]
            if index % 2 == 0:
                start = perf_counter()
                rows = db.execute(sql, (term,)).fetchall()
                durations["all_machines"].append((perf_counter() - start) * 1_000)
            else:
                machine = (index // 2 * 37) % MACHINES
                start = perf_counter()
                rows = db.execute(scoped_sql, (term, machine * GROUPS,
                                               (machine + 1) * GROUPS - 1)).fetchall()
                durations["one_machine"].append((perf_counter() - start) * 1_000)
                assert all(row[0] == machine for row in rows)
            assert len(rows) == (0 if term == "unmatched" else 20)
    return durations


def summary_ms(samples):
    """Report warm query latency using observed order statistics."""
    ordered = sorted(samples)
    return {"p50": median(ordered), "p95": ordered[474], "p99": ordered[494],
            "max": ordered[-1]}


def disk_bytes(path):
    """Count the database, write-ahead log, and shared-memory file."""
    return sum(file.stat().st_size for file in path.parent.glob(f"{path.name}*"))


def run(path):
    """Load 1,000 distinct machines, then search during snapshot replacement."""
    cpu_start = process_time()
    wall_start = perf_counter()
    with open_store(path) as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        db.execute("CREATE VIRTUAL TABLE summary USING fts5(machine UNINDEXED, service, detail)")
        ingest(db, range(MACHINES), revision=0)
        fill_wall = perf_counter() - wall_start
        fill_cpu = process_time() - cpu_start
        first_disk = disk_bytes(path)

        mixed_cpu = process_time()
        mixed_wall = perf_counter()
        with ThreadPoolExecutor(max_workers=1) as readers:
            result = readers.submit(search, path)
            ingest(db, range(MIXED_REPLACEMENTS), revision=1)
            query_ms = {scope: summary_ms(samples) for scope, samples in result.result().items()}
        mixed_cpu = process_time() - mixed_cpu
        mixed_wall = perf_counter() - mixed_wall

        assert db.execute("SELECT count(*) FROM summary").fetchone()[0] == MACHINES * GROUPS
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        checkpointed = disk_bytes(path)

    return {
        "sqlite_version": sqlite3.sqlite_version,
        "machines": MACHINES,
        "groups_per_machine": GROUPS,
        "example_snapshot_bytes": len(json.dumps(list(groups(0, 0))).encode()),
        "fill_wall_s": fill_wall,
        "fill_cpu_s": fill_cpu,
        "fill_snapshots_per_s": MACHINES / fill_wall,
        "fill_groups_per_s": MACHINES * GROUPS / fill_wall,
        "database_wal_shm_after_fill_bytes": first_disk,
        "database_wal_shm_after_checkpoint_bytes": checkpointed,
        "mixed_replacements": MIXED_REPLACEMENTS,
        "mixed_queries_per_scope": QUERY_COUNT,
        "mixed_wall_s": mixed_wall,
        "mixed_cpu_s": mixed_cpu,
        "mixed_query_ms": query_ms,
        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def main():
    """Write the measurements to stdout, using a new database path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    if args.database.exists():
        parser.error("database path already exists")
    print(json.dumps(run(args.database), indent=2))


if __name__ == "__main__":
    main()
