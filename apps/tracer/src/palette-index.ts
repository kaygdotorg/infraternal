// SPDX-License-Identifier: AGPL-3.0-only
/** Adapts the command palette's display rows to the D425 worker catalogue. */
import type { PaletteEntry } from "./core-screen";
import type { SearchIndex, SearchRow } from "./search-contract";

/** The result window requested at a time as the user reads or steps through the list. */
const PAGE_SIZE = 64;

/** The palette group that lists devices (J1958; named Devices by D469 as amended 2026-12-11, #955). */
const HOSTS_GROUP = "Devices";

/** What the palette says when nothing matches. It names devices, not hosts (D469 as amended, #955). */
export const PALETTE_NO_MATCH = "No matching devices, sessions or actions.";

/** Hidden search words: a person who types "machine" or "host" still finds devices. They are never shown. */
const OTHER_WORD_FOR_HOSTS = " machine machines host hosts";

/** One palette open owns one catalogue and releases it on close. */
export function createPaletteIndex(index: SearchIndex, labelOf: (entry: PaletteEntry) => string) {
  let previousKeys = new Map<string, number>();
  let nextId = 0;
  let entries = new Map<number, PaletteEntry>();
  let ready = Promise.resolve();

  /** Assigns stable IDs across a refresh while mapping them to the newest row callbacks. */
  const replace = (rows: readonly PaletteEntry[]): void => {
    const keys = new Map<string, number>();
    const values = new Map<number, PaletteEntry>();
    const counts = new Map<string, number>();
    const searchRows: SearchRow[] = rows.map((entry) => {
      const label = labelOf(entry);
      const key = JSON.stringify([entry.action, entry.group, label]);
      const occurrence = counts.get(key) ?? 0;
      counts.set(key, occurrence + 1);
      const uniqueKey = `${key}:${occurrence}`;
      const id = previousKeys.get(uniqueKey) ?? ++nextId;
      keys.set(uniqueKey, id);
      values.set(id, entry);
      return {
        id, group: entry.group, title: entry.title ?? label,
        text: `${entry.group} ${label} ${entry.search ?? entry.hint}${entry.group === HOSTS_GROUP ? OTHER_WORD_FOR_HOSTS : ""}`,
        ...(entry.queryOnly ? { queryOnly: true } : {}),
      };
    });
    previousKeys = keys;
    entries = values;
    ready = index.replace(searchRows);
    // The query reports the error, including when several refreshes happen in the same turn.
    void ready.catch(() => undefined);
  };

  /** Resolves the given result page, or drops it if its catalogue changed while the worker answered. */
  const search = async (query: string, offset = 0) => {
    const mine = entries;
    await ready;
    if (mine !== entries) return undefined;
    const page = await index.search(query, { offset, limit: PAGE_SIZE });
    if (!page || mine !== entries) return undefined;
    return { entries: page.ids.flatMap((id) => mine.get(id) ?? []), more: page.more };
  };

  return { replace, search, close: () => index.close() };
}

/** The shared palette owns presentation and focus. This adapter supplies only ranked pages. */
export interface IndexedPaletteHost {
  results: HTMLElement;
  paint(rows: readonly PaletteEntry[], hasQuery: boolean, preserveAction?: string, status?: string): void;
  select(index: number): void;
  hidden(): boolean;
  query(): string;
  selected(): { index: number; action: string | undefined };
}

/** A shell-only enhancement to the existing palette. Each open has its own worker catalogue. */
export interface IndexedPalette {
  readonly pending: boolean;
  replace(rows: readonly PaletteEntry[]): void;
  render(query: string, preserveAction?: string): void;
  advance(): boolean;
  close(): void;
  dispose(): void;
}

/** Mounts paged Search only on the shell's palette. Closing Search releases the catalogue. */
export function mountIndexedPalette(
  host: IndexedPaletteHost, create: () => SearchIndex, labelOf: (entry: PaletteEntry) => string,
): IndexedPalette {
  let index: ReturnType<typeof createPaletteIndex> | undefined;
  let catalogue: readonly PaletteEntry[] = [];
  let rows: PaletteEntry[] = [];
  let indexedQuery: string | undefined;
  let more = false;
  let pending = false;
  let turn = 0;

  /** Clears the catalogue and any response that belongs to it. */
  const close = (): void => {
    turn++;
    index?.close();
    index = undefined;
    catalogue = [];
    rows = [];
    indexedQuery = undefined;
    more = false;
    pending = false;
    host.results.removeAttribute("aria-busy");
  };

  /** Fetches one page. An older query may finish, but only the latest may paint. */
  const load = (query: string, preserveAction?: string, advance = false): void => {
    if (!index) {
      index = createPaletteIndex(create(), labelOf);
      index.replace(catalogue);
    }
    const current = ++turn;
    const offset = rows.length;
    pending = true;
    host.results.setAttribute("aria-busy", "true");
    if (!offset) host.paint([], false, undefined, "Searching…");
    void index.search(query, offset).then((page) => {
      if (current !== turn) return;
      pending = false;
      host.results.removeAttribute("aria-busy");
      if (!page) return;
      rows = [...rows, ...page.entries];
      indexedQuery = query;
      more = page.more;
      const top = host.results.scrollTop;
      host.paint(rows, Boolean(query.trim()), preserveAction);
      host.results.scrollTop = top;
      if (advance && rows.length > offset) host.select(offset);
    }, () => {
      if (current !== turn) return;
      pending = more = false;
      host.results.removeAttribute("aria-busy");
      index?.close();
      index = undefined;
      host.paint(rows, Boolean(query.trim()), preserveAction, "Couldn't search. Type again or reopen Search.");
    });
  };

  /** Only the opt-in palette needs to ask for more rows near its scroll edge. */
  const onScroll = (): void => {
    const { results } = host;
    if (!host.hidden() && more && !pending && results.scrollHeight - results.scrollTop - results.clientHeight <= 64) {
      load(host.query(), host.selected().action);
    }
  };
  host.results.addEventListener("scroll", onScroll, { passive: true });
  return {
    get pending() { return pending; },
    replace(next) {
      catalogue = next;
      index?.replace(next);
      indexedQuery = undefined;
      rows = [];
      more = false;
      turn++;
    },
    render(query, preserveAction) {
      if (query === indexedQuery) {
        host.paint(rows, Boolean(query.trim()), preserveAction);
        return;
      }
      indexedQuery = undefined;
      rows = [];
      more = false;
      load(query, preserveAction);
    },
    advance() {
      const selected = host.selected();
      if (!more || pending || selected.index !== rows.length - 1) return false;
      load(host.query(), selected.action, true);
      return true;
    },
    close,
    dispose() { host.results.removeEventListener("scroll", onScroll); close(); },
  };
}
