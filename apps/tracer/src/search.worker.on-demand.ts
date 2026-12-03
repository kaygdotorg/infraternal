// SPDX-License-Identifier: AGPL-3.0-only
/** @file The search worker owns its WebAssembly memory and never polls while idle. */
import { SEARCH_LOADER_PATH, type SearchCommand, type SearchReply, type WireCount, type WireWindow } from "./search-wire";

/** The generated binding is shipped beside the lazy worker as a runtime module. */
interface BrowserCatalogue {
  /** Start building a new snapshot. */
  begin_replace(): void;
  /** Accept one bounded batch. */
  append(data: string): void;
  /** Publish the replacement and return its count. */
  commit(): number;
  /** Set the current query and its page bounds. */
  begin_window(text: string, ranked: boolean, offset: number, limit: number): void;
  /** Advance the page by one short slice. */
  window_step(): string | undefined;
  /** Compute one slice of the current query's count. */
  count_step(offset: number): string;
}

/** Load the production binding on the worker's first request. */
async function open(): Promise<BrowserCatalogue> {
  const path = new URL(SEARCH_LOADER_PATH, import.meta.url);
  const binding = await import(path.href) as { default(): Promise<unknown>; BrowserCatalogue: new () => BrowserCatalogue };
  await binding.default();
  return new binding.BrowserCatalogue();
}

/** Keep one initialization promise for the lifetime of the worker. */
let ready: Promise<BrowserCatalogue> | undefined;
/** Structured clone and the message loop provide the only scheduler here. */
const scope = globalThis as unknown as {
  onmessage: (event: MessageEvent<SearchCommand>) => void;
  postMessage(reply: SearchReply): void;
};

/** A bounded mailbox operation returns before another command is sent. */
async function execute(command: SearchCommand): Promise<number | WireWindow | WireCount | undefined> {
  const index = await (ready ??= open());
  switch (command.kind) {
    case "begin": index.begin_replace(); return undefined;
    case "append": index.append(command.json); return undefined;
    case "commit": return index.commit();
    case "window":
      index.begin_window(command.text, command.ranked, command.offset, command.limit);
      return advance(index);
    case "step": return advance(index);
    case "count": return JSON.parse(index.count_step(command.offset)) as WireCount;
  }
}

/** Start the first slice in the request that sets the query. Later requests use the same budget. */
function advance(index: BrowserCatalogue): WireWindow | undefined {
  // Spend at most one short slice past the deadline. No timer stays live between requests.
  const deadline = performance.now() + 1;
  for (let slice = 0; slice < 16; slice++) {
    const json = index.window_step();
    if (json !== undefined) return JSON.parse(json) as WireWindow;
    if (performance.now() >= deadline) break;
  }
  return undefined;
}

scope.onmessage = ({ data }) => {
  void execute(data).then(
    (value) => scope.postMessage(value === undefined ? { ok: true } : { ok: true, value }),
    (error: unknown) => scope.postMessage({ ok: false, error: error instanceof Error ? error.message : String(error) }),
  );
};
