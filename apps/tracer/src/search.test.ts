// SPDX-License-Identifier: AGPL-3.0-only
/** @file The worker queue must resolve superseded operations and report backend failures. */
import { expect, test } from "bun:test";
import { createSearchIndex } from "./search";
import { SEARCH_BATCH_BYTES, type SearchCommand, type SearchReply } from "./search-wire";

/** A manually driven worker with event-driven command observation. */
class SearchTestWorker {
  /** The worker created by the current test. */
  static current: SearchTestWorker | undefined;
  /** Reception hooks match the browser worker surface. */
  onmessage?: (event: MessageEvent<SearchReply>) => void;
  onerror?: (event: { message: string }) => void;
  onmessageerror?: () => void;
  private queued: SearchCommand[] = [];
  private read: ((command: SearchCommand) => void) | undefined;

  /** Expose the new worker to the test once the first command starts. */
  constructor() { SearchTestWorker.current = this; }

  /** Record exactly what was sent, preserving order. */
  postMessage(command: SearchCommand): void {
    const read = this.read;
    this.read = undefined;
    if (read) read(command);
    else this.queued.push(command);
  }

  /** Fake termination requires no process cleanup. */
  terminate(): void {}

  /** Observe the next command without a fixed wait. */
  next(): Promise<SearchCommand> {
    const command = this.queued.shift();
    if (command) return Promise.resolve(command);
    return new Promise((resolve) => { this.read = resolve; });
  }

  /** Complete the current request. */
  reply(data: SearchReply): void { this.onmessage?.(new MessageEvent("message", { data })); }
}

/** Install the fake only for the current test and restore the real worker. */
async function withTestWorker(run: (index: ReturnType<typeof createSearchIndex>) => Promise<void>): Promise<void> {
  const prior = globalThis.Worker;
  globalThis.Worker = SearchTestWorker as unknown as typeof Worker;
  const index = createSearchIndex();
  try { await run(index); }
  finally {
    index.close();
    globalThis.Worker = prior;
    SearchTestWorker.current = undefined;
  }
}

/** The current worker has one acknowledged message per step. */
async function expectNext(worker: SearchTestWorker, kind: SearchCommand["kind"]): Promise<SearchCommand> {
  const command = await worker.next();
  expect(command.kind).toBe(kind);
  return command;
}

/** Stage a one-row catalogue and return the published worker. */
async function publish(index: ReturnType<typeof createSearchIndex>): Promise<SearchTestWorker> {
  const pending = index.replace([{ id: 3, text: "First" }]);
  const worker = SearchTestWorker.current!;
  await expectNext(worker, "begin");
  worker.reply({ ok: true });
  await expectNext(worker, "append");
  worker.reply({ ok: true });
  await expectNext(worker, "commit");
  worker.reply({ ok: true, value: 1 });
  await pending;
  return worker;
}

/** A newer window takes the next command slot after one in-flight step. */
test("superseded search errors and steps yield to the latest window", async () => {
  await withTestWorker(async (index) => {
    const old = index.search("old");
    const worker = SearchTestWorker.current!;
    await expectNext(worker, "window");
    worker.reply({ ok: true });
    await expectNext(worker, "step");
    const middle = index.search("middle");
    const latest = index.search("latest");
    worker.reply({ ok: false, error: "stale worker failure" });
    expect(await old).toBeUndefined();
    expect(await middle).toBeUndefined();
    expect(await worker.next()).toMatchObject({ kind: "window", text: "latest" });
    worker.reply({ ok: true });
    await expectNext(worker, "step");
    worker.reply({ ok: true, value: { ids: [3], more: true } });
    expect(await latest).toMatchObject({ ids: [3], more: true });
  });
});

/** A rejected replacement drops only its staging area: the published snapshot and its count stay usable in the same worker (#1090). */
test("a rejected replacement leaves the published catalogue usable", async () => {
  await withTestWorker(async (index) => {
    const live = await publish(index);
    const rejected = index.replace([{ id: 3, text: "First" }, { id: 3, text: "Duplicate" }]);
    const rejection = rejected.catch((error: unknown) => error);
    expect(SearchTestWorker.current).toBe(live);
    await expectNext(live, "begin");
    live.reply({ ok: true });
    await expectNext(live, "append");
    live.reply({ ok: false, error: "invalid replacement" });
    expect(await rejection).toEqual(new Error("invalid replacement"));
    const result = index.search("first");
    await expectNext(live, "window");
    live.reply({ ok: true });
    await expectNext(live, "step");
    live.reply({ ok: true, value: { ids: [3], more: false } });
    const window = await result;
    const count = window!.count();
    await expectNext(live, "count");
    const latest = index.search("other");
    live.reply({ ok: false, error: "old count failed" });
    expect(await count).toBeUndefined();
    await expectNext(live, "window");
    live.reply({ ok: true });
    await expectNext(live, "step");
    live.reply({ ok: true, value: { ids: [], more: false } });
    expect(await latest).toMatchObject({ ids: [] });
  });
});

/**
 * Every replacement goes to the one worker (#1090). A worker per replacement made each palette open and each session change
 * load the worker and its WebAssembly again, and a search waited for that.
 */
test("replacements reuse the worker that holds the catalogue", async () => {
  await withTestWorker(async (index) => {
    const live = await publish(index);
    const again = index.replace([{ id: 4, text: "Second" }]);
    expect(SearchTestWorker.current).toBe(live);
    await expectNext(live, "begin");
    live.reply({ ok: true });
    await expectNext(live, "append");
    live.reply({ ok: true });
    await expectNext(live, "commit");
    live.reply({ ok: true, value: 1 });
    await again;
  });
});

/**
 * A query started while a replacement's message waits in the mailbox must not drop it. Here an older query's window is in the
 * worker, so the replacement's `begin` is the queued message when the newer search cancels: the replacement still runs to its
 * commit, and the newer search then reads the new catalogue.
 */
test("a search during a replacement waits for it and does not cancel it", async () => {
  await withTestWorker(async (index) => {
    const live = await publish(index);
    const older = index.search("first");
    await expectNext(live, "window");
    const pending = index.replace([{ id: 5, text: "Third" }]);
    const result = index.search("third");
    live.reply({ ok: true, value: { ids: [3], more: false } });
    expect(await older).toBeUndefined();
    await expectNext(live, "begin");
    live.reply({ ok: true });
    await expectNext(live, "append");
    live.reply({ ok: true });
    await expectNext(live, "commit");
    live.reply({ ok: true, value: 1 });
    await pending;
    expect(await live.next()).toMatchObject({ kind: "window", text: "third" });
    live.reply({ ok: true, value: { ids: [5], more: false } });
    expect(await result).toMatchObject({ ids: [5] });
  });
});

/** A newer replacement supersedes an older one still being written; only the newer one is committed. */
test("a newer replacement supersedes one in progress", async () => {
  await withTestWorker(async (index) => {
    const live = await publish(index);
    const older = index.replace([{ id: 6, text: "Old" }]);
    await expectNext(live, "begin");
    const newer = index.replace([{ id: 7, text: "New" }]);
    live.reply({ ok: true });
    await older;
    await expectNext(live, "begin");
    live.reply({ ok: true });
    const batch = await expectNext(live, "append");
    expect(batch.kind === "append" && batch.json).toContain("New");
    live.reply({ ok: true });
    await expectNext(live, "commit");
    live.reply({ ok: true, value: 1 });
    await newer;
  });
});

/** JSON escaping can expand valid fields. Every parcel still stays within the byte cap. */
test("sizes catalogue batches by encoded bytes", async () => {
  await withTestWorker(async (index) => {
    const field = String.fromCharCode(0).repeat(4096);
    const pending = index.replace(Array.from({ length: 24 }, (_, id) => ({ id, title: field, text: field, group: field })));
    const worker = SearchTestWorker.current!;
    await expectNext(worker, "begin");
    worker.reply({ ok: true });
    let rows = 0;
    while (rows < 24) {
      const batch = await expectNext(worker, "append");
      if (batch.kind !== "append") throw new Error("missing append");
      expect(new TextEncoder().encode(batch.json).length).toBeLessThanOrEqual(SEARCH_BATCH_BYTES);
      rows += (JSON.parse(batch.json) as unknown[]).length;
      worker.reply({ ok: true });
    }
    await expectNext(worker, "commit");
    worker.reply({ ok: true, value: 24 });
    await pending;
  });
});

/** An active failure rejects, including a fatal worker startup error. */
test("worker failure remains visible to the caller", async () => {
  await withTestWorker(async (index) => {
    const pending = index.search("offline");
    SearchTestWorker.current!.onerror?.({ message: "worker unavailable" });
    await expect(pending).rejects.toThrow("worker unavailable");
    await expect(index.search("retry")).rejects.toThrow("worker unavailable");
  });
});

/** UTF-8 limits are checked before sending data to a worker. */
test("rejects a wide query before starting a worker", async () => {
  await withTestWorker(async (index) => {
    await expect(index.search("é".repeat(257))).rejects.toThrow("search query is too long");
    expect(SearchTestWorker.current).toBeUndefined();
  });
});

/** A first step may finish before any follow-up message is needed. */
test("uses a complete window returned by the opening request", async () => {
  await withTestWorker(async (index) => {
    const pending = index.search("mesh");
    const worker = SearchTestWorker.current!;
    await expectNext(worker, "window");
    worker.reply({ ok: true, value: { ids: [7], more: false } });
    expect(await pending).toMatchObject({ ids: [7], more: false });
  });
});

/** A shorter worker slice resumes at its returned cursor. */
test("counts from the cursor returned by the worker", async () => {
  await withTestWorker(async (index) => {
    const pending = index.replace([{ id: 1, text: "mesh" }, { id: 2, text: "other" }]);
    const worker = SearchTestWorker.current!;
    await expectNext(worker, "begin");
    worker.reply({ ok: true });
    await expectNext(worker, "append");
    worker.reply({ ok: true });
    await expectNext(worker, "commit");
    worker.reply({ ok: true, value: 2 });
    await pending;
    const result = index.search("mesh");
    await expectNext(worker, "window");
    worker.reply({ ok: true, value: { ids: [1], more: false } });
    const count = (await result)!.count();
    expect(await expectNext(worker, "count")).toMatchObject({ offset: 0 });
    worker.reply({ ok: true, value: { matches: 1, next: 1 } });
    expect(await expectNext(worker, "count")).toMatchObject({ offset: 1 });
    worker.reply({ ok: true, value: { matches: 0, next: 2 } });
    expect(await count).toBe(1);
  });
});

/**
 * A replacement whose commit was already sent is published by the worker even when a newer replacement starts meanwhile. If
 * the newer one then fails, the count must still cover every published row: it reads the size of the worker's last commit.
 */
test("the count follows a commit that a failed newer replacement left published", async () => {
  await withTestWorker(async (index) => {
    const live = await publish(index);
    const older = index.replace([{ id: 1, text: "mesh" }, { id: 2, text: "mesh" }]);
    await expectNext(live, "begin");
    live.reply({ ok: true });
    await expectNext(live, "append");
    live.reply({ ok: true });
    await expectNext(live, "commit");
    // A newer replacement with an oversize field fails before it sends anything.
    const newer = index.replace([{ id: 3, text: "x".repeat(5000) }]);
    await expect(newer).rejects.toThrow("search catalogue field is too large");
    live.reply({ ok: true, value: 2 });
    await older;
    const result = index.search("mesh");
    await expectNext(live, "window");
    live.reply({ ok: true, value: { ids: [1, 2], more: false } });
    const count = (await result)!.count();
    expect(await expectNext(live, "count")).toMatchObject({ offset: 0 });
    live.reply({ ok: true, value: { matches: 1, next: 1 } });
    expect(await expectNext(live, "count")).toMatchObject({ offset: 1 });
    live.reply({ ok: true, value: { matches: 1, next: 2 } });
    expect(await count).toBe(2);
  });
});
