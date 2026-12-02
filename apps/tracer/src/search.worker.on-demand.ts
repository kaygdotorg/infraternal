// SPDX-License-Identifier: AGPL-3.0-only
/** @file The search worker owns its WebAssembly memory and never polls while idle. */
import { SEARCH_COUNTS, type SearchCommand, type SearchReply, type WireWindow } from "./search-wire";

/** The generated binding is shipped beside the lazy worker as a runtime module. */
interface BrowserCatalogue {
  /** Start building a new snapshot. */
  begin_replace(): void;
  /** Accept one bounded batch. */
  append(data: string): void;
  /** Drop any staged input. */
  abort_replace(): void;
  /** Publish the replacement and return its count. */
  commit(): number;
  /** Return IDs and an overflow bit as a small JSON reply. */
  window(text: string, ranked: boolean, offset: number, limit: number): string;
  /** Compute one slice of the current query's count. */
  count(offset: number, limit: number): number;
}

/** Load the production binding on the worker's first request. */
async function open(): Promise<BrowserCatalogue> {
  const path = new URL("./search/infraternal_search.js", import.meta.url);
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
async function execute(command: SearchCommand): Promise<number | WireWindow | undefined> {
  const index = await (ready ??= open());
  switch (command.kind) {
    case "begin": index.begin_replace(); return undefined;
    case "append": index.append(JSON.stringify(command.rows)); return undefined;
    case "abort": index.abort_replace(); return undefined;
    case "commit": return index.commit();
    case "window": return JSON.parse(index.window(command.text, command.ranked, command.offset, command.limit)) as WireWindow;
    case "count": return index.count(command.offset, SEARCH_COUNTS);
  }
}

scope.onmessage = ({ data }) => {
  void execute(data).then(
    (value) => scope.postMessage(value === undefined ? { ok: true } : { ok: true, value }),
    (error: unknown) => scope.postMessage({ ok: false, error: error instanceof Error ? error.message : String(error) }),
  );
};
