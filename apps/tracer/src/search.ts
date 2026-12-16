// SPDX-License-Identifier: AGPL-3.0-only
/** @file Lazy D425 worker adapter for the palette and grouped list filters. */
import type { SearchIndex, SearchOptions, SearchRow, SearchWindow } from "./search-contract";
import { SEARCH_BATCH_BYTES, SEARCH_WORKER_PATH, type SearchCommand, type SearchReply } from "./search-wire";

/** Caps match the shared Rust input limits. */
const MAX_ROWS = 1_000_000;
/** Refuse an oversize input field before encoding or cloning it. */
const MAX_FIELD_BYTES = 4096;
/** Refuse oversize queries before cloning or encoding them in the worker. */
const MAX_QUERY_BYTES = 512;

/** One message whose completion is delivered once. */
interface Work {
  /** The operation and its single typed reply. */
  command: SearchCommand;
  /** Undefined means the operation was superseded before delivery. */
  resolve(reply: SearchReply | undefined): void;
}

/** A worker owns one snapshot and has at most one active and one pending message. */
class Mailbox {
  private worker: Worker | undefined;
  private active: Work | undefined;
  private queued: Work | undefined;
  private closed = false;
  private error: Error | undefined;

  /** Send one command. A more recent queued command replaces an older queued command. */
  async send(command: SearchCommand): Promise<Extract<SearchReply, { ok: true }> | undefined> {
    if (this.error) throw this.error;
    if (this.closed) return undefined;
    const reply = await new Promise<SearchReply | undefined>((resolve) => {
      this.dropQueued();
      this.queued = { command, resolve };
      this.pump();
    });
    if (reply?.ok === false) throw new Error(reply.error);
    return reply;
  }

  /** Cancel the pending command without another message to the worker. */
  dropQueued(): void {
    this.queued?.resolve(undefined);
    this.queued = undefined;
  }

  /**
   * Cancel the pending command only if it reads the catalogue (a window, a step or a count). A replacement shares this
   * mailbox, and a newer query must not drop its `begin`, `append` or `commit`: the catalogue would stay unpublished.
   */
  dropQueuedQuery(): void {
    const kind = this.queued?.command.kind;
    if (kind === "window" || kind === "step" || kind === "count") this.dropQueued();
  }

  /** End any active and pending calls, then release the worker and its linear memory. */
  close(): void {
    this.closed = true;
    this.dropQueued();
    this.active?.resolve(undefined);
    this.active = undefined;
    this.worker?.terminate();
    this.worker = undefined;
  }

  /** Send the sole pending message when the worker is ready for it. */
  private pump(): void {
    const work = this.queued;
    if (this.active || !work || this.closed) return;
    this.queued = undefined;
    this.active = work;
    try { (this.worker ??= this.open()).postMessage(work.command); }
    catch (error) { this.fail(error instanceof Error ? error : new Error(String(error))); }
  }

  /** Preserve a fatal error for active and future callers. */
  private fail(error: Error): void {
    this.error = error;
    const failure = { ok: false, error: error.message } as const;
    this.active?.resolve(failure);
    this.queued?.resolve(failure);
    this.close();
  }

  /** A new worker starts only when it receives its first message. */
  private open(): Worker {
    const worker = new Worker(new URL(SEARCH_WORKER_PATH, import.meta.url), { type: "module" });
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

/** Encode bounded batches once and reject oversize fields before making a copy. */
function* batches(rows: readonly SearchRow[]): Generator<string> {
  const encoder = new TextEncoder();
  let parts: string[] = [];
  let size = 2;
  for (const row of rows) {
    for (const value of [row.text, row.title, row.group]) {
      if (value !== undefined && (typeof value !== "string" || value.length > MAX_FIELD_BYTES || encoder.encode(value).length > MAX_FIELD_BYTES)) {
        throw new Error("search catalogue field is too large");
      }
    }
    const json = JSON.stringify({
      id: row.id, text: row.text, title: row.title, group: row.group, queryOnly: row.queryOnly,
    });
    const bytes = encoder.encode(json).length + 1;
    if (size + bytes > SEARCH_BATCH_BYTES && parts.length) {
      yield `[${parts.join(",")}]`;
      parts = [];
      size = 2;
    }
    parts.push(json);
    size += bytes;
  }
  if (parts.length) yield `[${parts.join(",")}]`;
}

/** Open a catalogue. Its worker and WebAssembly load only when first used. */
export function createSearchIndex(): SearchIndex {
  return new WorkerCatalogue();
}

/**
 * One worker holds the published catalogue and stages its replacements (#1090). The Rust catalogue keeps the published
 * snapshot until `commit`, so a search between replacements still reads the last one, and a rejected batch drops only the
 * staging area. A worker is never started per replacement: each start fetches the worker, its loader and the WebAssembly in
 * turn, one network round trip after another, and the palette replaces its catalogue on every open and every change of the
 * sessions it lists. A separate staging worker per replacement was the earlier design; it let a failed replacement return its
 * memory at once, but it made every replacement pay a full worker start (about 1.2 s at the test link's 300 ms round trip) and
 * made every search wait for it. A rejected replacement is a caller error (a duplicate ID, an oversize field), so its memory
 * staying with the worker until the next replacement or close is the cheaper side of that trade.
 */
class WorkerCatalogue implements SearchIndex {
  private readonly mailbox = new Mailbox();
  private replacing: Promise<void> | undefined;
  private closed = false;
  private turn = 0;
  /** Bumped by every replacement, so an older one stops at its next message. */
  private generation = 0;
  private size = 0;

  /** Cancel previous searches and publish only a fully admitted replacement. */
  replace(rows: readonly SearchRow[]): Promise<void> {
    if (this.closed) return Promise.reject(new Error("search index is closed"));
    if (rows.length > MAX_ROWS) return Promise.reject(new Error("search catalogue is too large"));
    this.cancel();
    const generation = ++this.generation;
    const replacement = this.writeRows(rows, generation);
    this.replacing = replacement;
    void replacement.finally(() => {
      if (this.replacing === replacement) this.replacing = undefined;
    }).catch(() => undefined);
    return replacement;
  }

  /** Issue one step at a time so the mailbox can serve a newer query within one step. */
  async search(query: string, options: SearchOptions = {}): Promise<SearchWindow | undefined> {
    if (this.closed) throw new Error("search index is closed");
    const offset = options.offset ?? 0;
    const limit = options.limit ?? 24;
    if (!Number.isInteger(offset) || offset < 0 || offset > MAX_ROWS || !Number.isInteger(limit) || limit < 1 || limit > 256) {
      throw new Error("search window is out of bounds");
    }
    this.cancel();
    if (query.length > MAX_QUERY_BYTES || new TextEncoder().encode(query).length > MAX_QUERY_BYTES) {
      throw new Error("search query is too long");
    }
    const turn = this.turn;
    if (this.replacing) await this.replacing.catch(() => undefined);
    if (turn !== this.turn) return undefined;
    try {
      let result = await this.mailbox.send({ kind: "window", text: query, ranked: options.order !== "source", offset, limit });
      while (result && turn === this.turn) {
        if (typeof result.value === "object" && "ids" in result.value) {
          let count: Promise<number | undefined> | undefined;
          const { ids, more, total } = result.value;
          return { ids, more, count: () => count ??= this.count(turn, total) };
        }
        result = await this.mailbox.send({ kind: "step" });
      }
    } catch (error) {
      if (turn === this.turn) throw error;
    }
    return undefined;
  }

  /** Stop scheduling work for the prior query and discard its queued message. A replacement in progress continues. */
  cancel(): void {
    this.turn++;
    this.mailbox.dropQueuedQuery();
  }

  /** Release the worker and its catalogue. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.cancel();
    this.mailbox.close();
  }

  /**
   * Stages the rows in the worker and publishes them. Every batch is encoded and checked before the first message, so an
   * oversize field never reaches the worker. A newer replacement drops this one's queued message (the mailbox resolves it as
   * superseded) or stops it at its next message, and the newer one's `begin` starts a fresh staging area.
   */
  private async writeRows(rows: readonly SearchRow[], generation: number): Promise<void> {
    const encoded = [...batches(rows)];
    const current = (): boolean => generation === this.generation;
    try {
      if (!await this.mailbox.send({ kind: "begin" }) || !current()) return;
      for (const json of encoded) {
        if (!await this.mailbox.send({ kind: "append", json }) || !current()) return;
      }
      const committed = await this.mailbox.send({ kind: "commit" });
      if (!committed) return;
      if (typeof committed.value !== "number") {
        if (current()) throw new Error("invalid search replacement reply");
        return;
      }
      // The worker published these rows even when a newer replacement has started since: that one may still fail and leave
      // them published, so the size always follows the last commit the worker made. Counting reads it as its bound.
      this.size = committed.value;
    } catch (error) {
      // Only the newest replacement reports: an older one's failure says nothing about the catalogue being published.
      if (current()) throw error;
    }
  }

  /** Count on demand, suppressing replies and errors for stale generations. */
  private async count(turn: number, known: number | undefined): Promise<number | undefined> {
    if (known !== undefined) return turn === this.turn ? known : undefined;
    let total = 0;
    try {
      for (let offset = 0; turn === this.turn && offset < this.size;) {
        const reply = await this.mailbox.send({ kind: "count", offset });
        if (!reply || turn !== this.turn) return undefined;
        const value = reply.value;
        if (typeof value !== "object" || !("next" in value) || value.next <= offset || value.next > this.size) {
          throw new Error("invalid search count reply");
        }
        total += value.matches;
        offset = value.next;
      }
    } catch (error) {
      if (turn === this.turn) throw error;
      return undefined;
    }
    return turn === this.turn ? total : undefined;
  }
}
