// SPDX-License-Identifier: AGPL-3.0-only
/** Adapts the command palette's display rows to the D425 worker catalogue. */
import type { PaletteEntry } from "./core-screen";
import { titled } from "./palette-entry";
import type { SearchIndex, SearchRow } from "./search-contract";

/** The result window requested at a time as the user reads or steps through the list. */
const PAGE_SIZE = 64;

/** One palette open owns one catalogue and releases it on close. */
export function createPaletteIndex(index: SearchIndex) {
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
      const { label } = titled(entry, false);
      const key = JSON.stringify([entry.action, entry.group, label]);
      const occurrence = counts.get(key) ?? 0;
      counts.set(key, occurrence + 1);
      const uniqueKey = `${key}:${occurrence}`;
      const id = previousKeys.get(uniqueKey) ?? ++nextId;
      keys.set(uniqueKey, id);
      values.set(id, entry);
      return {
        id, group: entry.group, title: entry.title ?? label,
        text: `${entry.group} ${label} ${entry.search ?? entry.hint}`,
        ...(entry.queryOnly ? { queryOnly: true } : {}),
      };
    });
    previousKeys = keys;
    entries = values;
    index.cancel();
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
