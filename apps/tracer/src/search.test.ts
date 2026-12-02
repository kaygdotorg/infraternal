// SPDX-License-Identifier: AGPL-3.0-only
/** @file The worker queue must resolve superseded operations and report backend failures. */
import { expect, test } from "bun:test";
import { createSearchIndex } from "./search";
import type { SearchCommand, SearchReply } from "./search-wire";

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

/** A burst of input keeps only the latest queued query. */
test("retains only the newest window while another worker message is in flight", async () => {
  await withTestWorker(async (index) => {
    const old = index.search("old");
    const middle = index.search("middle");
    const latest = index.search("latest");
    const worker = SearchTestWorker.current!;
    expect(await middle).toBeUndefined();
    expect(await worker.next()).toMatchObject({ kind: "window", text: "old" });
    worker.reply({ ok: true, value: { ids: [9], more: false } });
    expect(await old).toBeUndefined();
    expect(await worker.next()).toMatchObject({ kind: "window", text: "latest" });
    worker.reply({ ok: true, value: { ids: [3], more: true } });
    expect(await latest).toMatchObject({ ids: [3], more: true });
  });
});

/** A rejected replacement may not shrink an earlier committed count. */
test("a superseded in-flight commit stays available if the next catalogue fails", async () => {
  await withTestWorker(async (index) => {
    const first = index.replace([{ id: 3, text: "First" }]);
    const worker = SearchTestWorker.current!;
    expect((await worker.next()).kind).toBe("begin");
    worker.reply({ ok: true });
    expect((await worker.next()).kind).toBe("append");
    worker.reply({ ok: true });
    expect((await worker.next()).kind).toBe("commit");
    const rejected = index.replace([{ id: 7, text: "Bad" }]);
    const rejection = rejected.catch((error: unknown) => error);
    worker.reply({ ok: true, value: 1 });
    expect((await worker.next()).kind).toBe("begin");
    worker.reply({ ok: true });
    expect((await worker.next()).kind).toBe("append");
    worker.reply({ ok: false, error: "invalid replacement" });
    expect((await worker.next()).kind).toBe("abort");
    worker.reply({ ok: true });
    await first;
    expect(await rejection).toEqual(new Error("invalid replacement"));
    const result = index.search("first");
    expect((await worker.next()).kind).toBe("window");
    worker.reply({ ok: true, value: { ids: [3], more: false } });
    const window = await result;
    const count = window!.count();
    expect((await worker.next()).kind).toBe("count");
    const next = index.search("second");
    worker.reply({ ok: true, value: 1 });
    expect(await count).toBeUndefined();
    expect((await worker.next()).kind).toBe("window");
    worker.reply({ ok: true, value: { ids: [], more: false } });
    expect(await next).toMatchObject({ ids: [] });
  });
});

/** Startup failure rejects the request and the rest of the worker's queue. */
test("worker failure remains visible to the caller", async () => {
  await withTestWorker(async (index) => {
    const pending = index.search("offline");
    SearchTestWorker.current!.onerror?.({ message: "worker unavailable" });
    await expect(pending).rejects.toThrow("worker unavailable");
    await expect(index.search("retry")).rejects.toThrow("worker unavailable");
  });
});
