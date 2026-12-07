#!/usr/bin/env python3
"""Measure the socket boundary of the D260 FTS5 storage spike on loopback."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import multiprocessing
from pathlib import Path
import resource
from statistics import median
from time import perf_counter, process_time


def load_spike():
    """Load the generator, storage settings, and disk accounting from the first run."""
    spec = importlib.util.spec_from_file_location(
        "fts5", Path(__file__).with_name("fts5-summary-spike.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def request(address, value):
    """Run one complete producer or reader session on the loopback listener."""
    reader, writer = await asyncio.open_connection(*address)
    try:
        writer.write(json.dumps(value).encode() + b"\n")
        await writer.drain()
        return json.loads(await reader.readline())
    finally:
        writer.close()
        await writer.wait_closed()


async def serve(path, control, split):
    """Run the same workload with SQLite inline or on independent workers."""
    fts5 = load_spike()
    finished = asyncio.Event()
    cpu_start = process_time()
    loop = asyncio.get_running_loop()
    writer_worker = ThreadPoolExecutor(max_workers=1) if split else None
    reader_worker = ThreadPoolExecutor(max_workers=1) if split else None

    async def dispatch(worker, operation, *args):
        """Keep the fixture protocol identical across both worker layouts."""
        if worker is None:
            return operation(*args)
        return await loop.run_in_executor(worker, operation, *args)

    def open_writer():
        """Initialize WAL and the writer connection on its own thread."""
        db = fts5.open_store(path)
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        db.execute("CREATE VIRTUAL TABLE summary USING fts5(machine UNINDEXED, service, detail)")
        return db

    write_db = await dispatch(writer_worker, open_writer)
    read_db = await dispatch(reader_worker, fts5.open_store, path) if split else write_db

    def put(machine, entries):
        """Commit a complete replacement through the sole writer."""
        assert len(entries) == fts5.GROUPS
        assert all(row[1] == machine for row in entries)
        with write_db:
            write_db.execute("DELETE FROM summary WHERE rowid BETWEEN ? AND ?",
                             (machine * fts5.GROUPS, (machine + 1) * fts5.GROUPS - 1))
            write_db.executemany(
                "INSERT INTO summary(rowid, machine, service, detail) VALUES (?, ?, ?, ?)",
                entries,
            )
        return {"stored": len(entries)}

    def search(machine, query):
        """Use the reader's own committed WAL view and a bounded result."""
        return read_db.execute(
            "SELECT machine, service, detail FROM summary "
            "WHERE summary MATCH ? AND rowid BETWEEN ? AND ? LIMIT 20",
            (query, machine * fts5.GROUPS, (machine + 1) * fts5.GROUPS - 1),
        ).fetchall()

    def statistics():
        """Collect node totals after the load client has drained."""
        cpu = process_time() - cpu_start
        write_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return {
            "node_cpu_s": cpu,
            "node_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "disk_bytes": fts5.disk_bytes(path),
            "groups": write_db.execute("SELECT count(*) FROM summary").fetchone()[0],
            "sqlite_version": fts5.sqlite3.sqlite_version,
        }

    async def handle(reader, writer):
        """Commit snapshots, scope reads, and report after the final measurement."""
        try:
            req = json.loads(await reader.readline())
            machine = req.get("machine")
            if req["kind"] == "snapshot":
                result = await dispatch(writer_worker, put, machine, req["groups"])
            elif req["kind"] == "search":
                result = await dispatch(reader_worker, search, machine, req["query"])
            elif req["kind"] == "statistics":
                result = await dispatch(writer_worker, statistics)
            else:
                raise ValueError("unsupported fixture request")
            writer.write(json.dumps(result).encode() + b"\n")
            await writer.drain()
            if req["kind"] == "statistics":
                finished.set()
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        async with await asyncio.start_server(handle, "127.0.0.1", 0, limit=65536) as server:
            control.send(server.sockets[0].getsockname())
            await finished.wait()
    finally:
        if split:
            await dispatch(reader_worker, read_db.close)
            reader_worker.shutdown()
        await dispatch(writer_worker, write_db.close)
        if split:
            writer_worker.shutdown()


def serve_process(path, control, split):
    """Run the node without sharing the producer process's SQLite cache."""
    asyncio.run(serve(path, control, split))


async def load(address):
    """Run 1,000 initial producers, then interleave replacement and scoped reads."""
    fts5 = load_spike()
    durations = []
    semaphore = asyncio.Semaphore(16)

    async def write(machine, revision):
        """Send a bounded generated snapshot over its own TCP session."""
        async with semaphore:
            reply = await request(address, {"kind": "snapshot", "machine": machine,
                                            "groups": list(fts5.groups(machine, revision))})
            assert reply == {"stored": fts5.GROUPS}

    async def read(index):
        """Measure a bounded query after its task has acquired a client slot."""
        async with semaphore:
            machine = (37 * index) % fts5.MACHINES
            start = perf_counter()
            reply = await request(address, {"kind": "search", "machine": machine, "query": "retry"})
            durations.append((perf_counter() - start) * 1_000)
            assert len(reply) == 20 and all(row[0] == machine for row in reply)

    started = perf_counter()
    await asyncio.gather(*(write(machine, 0) for machine in range(fts5.MACHINES)))
    fill = perf_counter() - started

    started = perf_counter()
    for batch in range(100):
        await asyncio.gather(write(batch, 1), *(read(batch * 5 + n) for n in range(5)))
    mixed = perf_counter() - started

    report = await request(address, {"kind": "statistics"})
    assert report["groups"] == fts5.MACHINES * fts5.GROUPS
    return report | {
        "machines": fts5.MACHINES,
        "fill_s": fill,
        "snapshots_per_s": fts5.MACHINES / fill,
        "mixed_s": mixed,
        "mixed_replacements": 100,
        "mixed_reads": len(durations),
        "socket_search_ms_at_concurrency_6": fts5.summary_ms(durations),
    }


def main():
    """Run the fixture and always reap the child server."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--workers", choices=("inline", "split"), default="split")
    args = parser.parse_args()
    if args.database.exists():
        parser.error("database path already exists")
    rx, tx = multiprocessing.Pipe(duplex=False)
    process = multiprocessing.Process(target=serve_process,
                                      args=(args.database, tx, args.workers == "split"))
    process.start()
    tx.close()
    try:
        if not rx.poll(15):
            raise TimeoutError("fixture did not bind")
        measurements = asyncio.run(asyncio.wait_for(load(rx.recv()), 90))
        print(json.dumps({"workers": args.workers} | measurements, indent=2))
        process.join(5)
        if process.exitcode != 0:
            raise RuntimeError("fixture did not exit cleanly")
    finally:
        if process.is_alive():
            process.terminate()
            process.join()
        rx.close()


if __name__ == "__main__":
    main()
