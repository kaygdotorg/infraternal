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

/** One catalogue in the search worker, with stable row IDs across refreshes. The palette keeps it from open to open. */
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

  return {
    replace, search,
    /** Stops the worker's work on the last query; the catalogue stays. */
    cancel: () => index.cancel(),
    close: () => index.close(),
  };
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

/** A shell-only enhancement to the existing palette, backed by one worker catalogue for the life of the mount. */
export interface IndexedPalette {
  /** A query is with the worker and its rows are not painted yet. */
  readonly pending: boolean;
  /** Publishes the palette's rows to the worker, starting it if it is not running yet. */
  replace(rows: readonly PaletteEntry[]): void;
  /** Paints the rows for `query`: at once for an empty one, from the worker for any other. */
  render(query: string, preserveAction?: string): void;
  /** Loads the next page when the last row is selected; false when there is none to load. */
  advance(): boolean;
  /** Forgets the open's rows and query. The worker and its catalogue stay for the next open. */
  close(): void;
  /** Releases the worker and its catalogue, and stops listening to the list. */
  dispose(): void;
}

/**
 * The rows the worker lists for an empty query, worked out here instead: every row that is not `queryOnly`, in catalogue
 * order. That is the Rust catalogue's own rule (an empty query scans in source order and keeps the visible rows), so a
 * page of it is the same page the worker would send, and the palette shows its rows on the frame it opens (#1090).
 */
function emptyQueryPage(catalogue: readonly PaletteEntry[], offset: number): { entries: PaletteEntry[]; more: boolean } {
  const visible = catalogue.filter((entry) => !entry.queryOnly);
  return { entries: visible.slice(offset, offset + PAGE_SIZE), more: visible.length > offset + PAGE_SIZE };
}

/**
 * Runs `run` after the page has loaded and painted a frame, at the browser's next idle time (or two seconds after that at the
 * latest), and returns what cancels it. Where the browser has no idle callback (iOS Safari before 18.4, older web views), it
 * runs on the task after that painted frame. Either way the search worker's start never competes with the shell's first paint
 * (#1090 review: the previous fallback, `setTimeout(run, 0)`, ran during the mount, before the first paint).
 */
export function idleTask(run: () => void): () => void {
  let cancelled = false;
  let frame = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let idle: number | undefined;
  const whenIdle = (): void => {
    if (cancelled) return;
    if (typeof requestIdleCallback === "function") idle = requestIdleCallback(run, { timeout: 2000 });
    else run();
  };
  // A frame callback runs just before that frame paints, so a task queued from it runs after the paint.
  const afterPaint = (): void => { frame = requestAnimationFrame(() => { timer = setTimeout(whenIdle, 0); }); };
  if (document.readyState === "complete") afterPaint();
  else addEventListener("load", afterPaint, { once: true });
  return () => {
    cancelled = true;
    removeEventListener("load", afterPaint);
    cancelAnimationFrame(frame);
    clearTimeout(timer);
    if (idle !== undefined) cancelIdleCallback(idle);
  };
}

/**
 * Mounts paged Search only on the shell's palette (#1090). One worker serves every open until the mount is disposed, so a
 * later open and the first word typed in it never wait for a worker, its loader and its WebAssembly to load again: that start
 * took about 1.2 s at the test link's 300 ms round trip and showed "Searching…" on every open. Holding one idle worker
 * between opens is the cost. The empty query never waits for the worker at all (see `emptyQueryPage`).
 *
 * The worker starts once the page has loaded, painted and gone idle after the mount (`whenIdle`, see `idleTask`), or at the
 * first open if that comes sooner. Started only at the open, the first word typed on a fresh page waited about 1.15 s for it.
 * A page that never opens Search still loads the worker and its WebAssembly once, about 200 KB before compression, which is
 * the cost of that.
 */
export function mountIndexedPalette(
  host: IndexedPaletteHost, create: () => SearchIndex, labelOf: (entry: PaletteEntry) => string,
  whenIdle: (run: () => void) => () => void = idleTask,
): IndexedPalette {
  let index: ReturnType<typeof createPaletteIndex> | undefined;
  let catalogue: readonly PaletteEntry[] = [];
  let rows: PaletteEntry[] = [];
  let indexedQuery: string | undefined;
  let more = false;
  let pending = false;
  let turn = 0;

  /** Opens the worker catalogue with the current rows if there is none yet. */
  const ensureIndex = (): ReturnType<typeof createPaletteIndex> => {
    if (!index) {
      index = createPaletteIndex(create(), labelOf);
      index.replace(catalogue);
    }
    return index;
  };

  /**
   * Clears the open's rows and any response that belongs to them, and stops the worker's work on the last query. The worker
   * and its catalogue stay; the catalogue's rows are kept too, for the idle start, and the next open replaces them.
   */
  const close = (): void => {
    turn++;
    index?.cancel();
    rows = [];
    indexedQuery = undefined;
    more = false;
    pending = false;
    host.results.removeAttribute("aria-busy");
  };

  /** Adds one page to the list and paints it, keeping the scroll position and, when asked, selecting the page's first row. */
  const show = (query: string, page: { entries: PaletteEntry[]; more: boolean }, offset: number, preserveAction?: string, advance = false): void => {
    rows = [...rows, ...page.entries];
    indexedQuery = query;
    more = page.more;
    const top = host.results.scrollTop;
    host.paint(rows, Boolean(query.trim()), preserveAction);
    host.results.scrollTop = top;
    if (advance && rows.length > offset) host.select(offset);
  };

  /** Fetches one page. An older query may finish, but only the latest may paint. */
  const load = (query: string, preserveAction?: string, advance = false): void => {
    const live = ensureIndex();
    const current = ++turn;
    const offset = rows.length;
    if (!query.trim()) {
      // Nothing typed: the page is known without the worker, and a query still on its way there is now stale.
      live.cancel();
      pending = false;
      host.results.removeAttribute("aria-busy");
      show(query, emptyQueryPage(catalogue, offset), offset, preserveAction, advance);
      return;
    }
    pending = true;
    host.results.setAttribute("aria-busy", "true");
    if (!offset) host.paint([], false, undefined, "Searching…");
    void live.search(query, offset).then((page) => {
      if (current !== turn) return;
      pending = false;
      host.results.removeAttribute("aria-busy");
      if (page) show(query, page, offset, preserveAction, advance);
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
  const stopWarming = whenIdle(() => { ensureIndex(); });
  return {
    get pending() { return pending; },
    replace(next) {
      catalogue = next;
      // The first open starts the worker here, so it is loading while the empty query is painted from these rows.
      if (index) index.replace(next);
      else ensureIndex();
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
    dispose() {
      stopWarming();
      host.results.removeEventListener("scroll", onScroll);
      close();
      index?.close();
      index = undefined;
      catalogue = [];
    },
  };
}
