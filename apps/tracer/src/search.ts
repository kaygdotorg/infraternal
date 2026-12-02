// SPDX-License-Identifier: AGPL-3.0-only
/** @file Lazy D425 worker adapter for the palette and grouped list filters. */
import type { SearchIndex, SearchOptions, SearchRow, SearchWindow } from "./search-contract";
import { SEARCH_COUNTS, type SearchCommand, type SearchReply } from "./search-wire";

/** Large replacements send one acknowledged parcel at a time. */
const BATCH_ROWS = 1024;
/** Limits match the Rust core and keep validation errors out of the worker queue. */
const MAX_ROWS = 1_000_000;
/** Priorities prevent a pending count from delaying replacement or new input. */
type Lane = "replace" | "window" | "count";
/** One pending message and its single completion. */
interface Work {
  command: SearchCommand;
  resolve(reply: SearchReply | undefined): void;
}

/** Open a catalogue. Its worker and WebAssembly load only when first used. */
export function createSearchIndex(): SearchIndex {
  return new WorkerCatalogue();
}

/** One worker has at most one message in flight and one staged message per lane. */
class WorkerCatalogue implements SearchIndex {
  private worker: Worker | undefined;
  private active: Work | undefined;
  private readonly queued = new Map<Lane, Work>();
  private broken: Error | undefined;
  private closed = false;
  private version = 0;
  private turn = 0;
  private size = 0;
  private replacing: Promise<void> | undefined;

  /** A new replacement cancels prior searches before any input crosses the boundary. */
  replace(rows: readonly SearchRow[]): Promise<void> {
    if (this.closed) return Promise.reject(new Error("search index is closed"));
    if (rows.length > MAX_ROWS) return Promise.reject(new Error("search catalogue is too large"));
    const version = ++this.version;
    this.cancel();
    this.drop("replace");
    const replacement = this.writeRows(rows, version);
    this.replacing = replacement;
    void replacement.finally(() => {
      if (this.replacing === replacement) this.replacing = undefined;
    }).catch(() => undefined);
    return replacement;
  }

  /** Only the latest query can request a result or continue a count. */
  async search(query: string, options: SearchOptions = {}): Promise<SearchWindow | undefined> {
    if (this.closed) throw new Error("search index is closed");
    const offset = options.offset ?? 0;
    const limit = options.limit ?? 24;
    if (!Number.isInteger(offset) || offset < 0 || offset > MAX_ROWS || !Number.isInteger(limit) || limit < 1 || limit > 256) {
      throw new Error("search window is out of bounds");
    }
    this.cancel();
    const turn = this.turn;
    // A rejected replacement leaves the previous catalogue usable.
    if (this.replacing) await this.replacing.catch(() => undefined);
    if (turn !== this.turn) return undefined;
    const result = await this.send("window", { kind: "window", text: query, ranked: options.order !== "source", offset, limit });
    if (turn !== this.turn || !result) return undefined;
    if (typeof result.value !== "object") throw new Error("invalid search window reply");
    let count: Promise<number | undefined> | undefined;
    return { ...result.value, count: () => count ??= this.count(turn) };
  }

  /** In-flight work can finish its current bounded operation. Its reply is ignored. */
  cancel(): void {
    this.turn++;
    this.drop("window");
    this.drop("count");
  }

  /** End all pending operations and release the worker. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.version++;
    this.cancel();
    this.drop("replace");
    this.active?.resolve(undefined);
    this.active = undefined;
    this.worker?.terminate();
    this.worker = undefined;
  }

  /** Transfer only one batch at a time and publish only the complete replacement. */
  private async writeRows(rows: readonly SearchRow[], version: number): Promise<void> {
    try {
      await this.send("replace", { kind: "begin" });
      for (let at = 0; version === this.version && at < rows.length; at += BATCH_ROWS) {
        await this.send("replace", { kind: "append", rows: rows.slice(at, at + BATCH_ROWS) });
      }
      if (version !== this.version) return;
      const committed = await this.send("replace", { kind: "commit" });
      // Once a commit reaches the worker it may publish even if the caller has already replaced it.
      if (typeof committed?.value === "number") this.size = committed.value;
    } catch (error) {
      if (version !== this.version) return;
      await this.send("replace", { kind: "abort" }).catch(() => undefined);
      throw error;
    }
  }

  /** Count only on demand, with a turn check after every worker slice. */
  private async count(turn: number): Promise<number | undefined> {
    let total = 0;
    for (let offset = 0; turn === this.turn && offset < this.size; offset += SEARCH_COUNTS) {
      const reply = await this.send("count", { kind: "count", offset });
      if (!reply || turn !== this.turn) return undefined;
      if (typeof reply.value !== "number") throw new Error("invalid search count reply");
      total += reply.value;
    }
    return turn === this.turn ? total : undefined;
  }

  /** Resolve superseded queued work without creating another worker message. */
  private drop(lane: Lane): void {
    this.queued.get(lane)?.resolve(undefined);
    this.queued.delete(lane);
  }

  /** Submit just the most recent pending command in each lane. */
  private async send(lane: Lane, command: SearchCommand): Promise<Extract<SearchReply, { ok: true }> | undefined> {
    if (this.closed) return undefined;
    if (this.broken) throw this.broken;
    const reply = await new Promise<SearchReply | undefined>((resolve) => {
      this.drop(lane);
      this.queued.set(lane, { command, resolve });
      this.pump();
    });
    if (reply?.ok === false) throw new Error(reply.error);
    return reply;
  }

  /** Complete the active request before sending the next queued command. */
  private pump(): void {
    if (this.active || this.closed || this.broken) return;
    for (const lane of ["replace", "window", "count"] as const) {
      const work = this.queued.get(lane);
      if (!work) continue;
      this.queued.delete(lane);
      this.active = work;
      try { (this.worker ??= this.openWorker()).postMessage(work.command); }
      catch (error) { this.fail(error instanceof Error ? error : new Error(String(error))); }
      return;
    }
  }

  /** A worker load or execution failure rejects outstanding work and can be shown by the caller. */
  private fail(error: Error): void {
    this.broken = error;
    const failed = { ok: false, error: error.message } as const;
    this.active?.resolve(failed);
    this.active = undefined;
    for (const work of this.queued.values()) work.resolve(failed);
    this.queued.clear();
    this.worker?.terminate();
    this.worker = undefined;
  }

  /** Open the emitted module worker, independent of the visible surface's lifetime. */
  private openWorker(): Worker {
    const worker = new Worker(new URL("./search.worker.on-demand.js", import.meta.url), { type: "module" });
    worker.onmessage = ({ data }: MessageEvent<SearchReply>) => {
      const work = this.active;
      this.active = undefined;
      work?.resolve(data);
      this.pump();
    };
    worker.onerror = (event) => this.fail(new Error(event.message || "search worker failed"));
    worker.onmessageerror = () => this.fail(new Error("search worker reply could not be read"));
    return worker;
  }
}
