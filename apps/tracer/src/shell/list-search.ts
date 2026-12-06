// SPDX-License-Identifier: AGPL-3.0-only
/** Filters a shared grouped list with the same search index as the palette. */
import type { GroupedList, ListGroup, ListItem } from "../../../../packages/ui/src/grouped-list";
import type { SearchIndex, SearchRow } from "../search-contract";

/** One list requests worker pages in source order and keeps its own selection. */
export function createListSearch(
  createIndex: () => SearchIndex,
  list: GroupedList,
  report: (query: string, message: string) => void,
) {
  let groups: readonly ListGroup[] = [];
  let index: SearchIndex | undefined;
  let ready = Promise.resolve();
  let ids = new Map<string, number>();
  let locations = new Map<number, { item: ListItem; group: ListGroup }>();
  let nextId = 0;
  let matches = new Set<number>();
  let turn = 0;
  let query = "";
  let more = false;
  let pending = false;

  /** Changes only the corpus. The same item keeps its worker ID while it is in this list. */
  const replace = (): void => {
    if (!index) return;
    const next = new Map<string, number>();
    const rows: SearchRow[] = [];
    const found = new Map<number, { item: ListItem; group: ListGroup }>();
    for (const group of groups) for (const item of group.items) {
      const id = ids.get(item.id) ?? ++nextId;
      next.set(item.id, id);
      found.set(id, { item, group });
      rows.push({ id, text: [group.heading, item.title, item.detail, item.trailing].filter(Boolean).join(" ") });
    }
    ids = next;
    locations = found;
    ready = index.replace(rows);
    void ready.catch(() => undefined);
  };

  /** Keeps the source grouping and order after the worker has returned matching IDs. */
  const paint = (): void => {
    if (!query) { list.set(groups, list.selected); return; }
    const matchedGroups = new Map<ListGroup, ListItem[]>();
    for (const id of matches) {
      const location = locations.get(id);
      if (!location) continue;
      const { group, item } = location;
      const items = matchedGroups.get(group);
      if (items) items.push(item);
      else matchedGroups.set(group, [item]);
    }
    list.set([...matchedGroups].map(([group, items]) => ({ ...group, items })), list.selected);
  };

  /** Applies results only while the list, query and corpus still match the request. */
  const search = (append = false): void => {
    const worker = index;
    if (!worker) return;
    const mine = ++turn;
    const text = query;
    pending = true;
    if (!append) { matches = new Set(); more = false; }
    void ready.then(() => mine === turn ? worker.search(text, { order: "source", offset: matches.size, limit: 64 }) : undefined).then((page) => {
      if (mine !== turn) return;
      pending = false;
      if (!page) return;
      for (const id of page.ids) matches.add(id);
      more = page.more;
      paint();
      report(query, matches.size ? "" : "No matching items.");
    }).catch(() => {
      if (mine !== turn) return;
      close();
      paint();
      report(query, "Couldn't filter this list. Type again to retry.");
    });
  };

  /** Releases the worker when the query goes away or the list closes. */
  const close = (): void => {
    ++turn;
    index?.close();
    index = undefined;
    ids.clear();
    locations.clear();
    matches.clear();
    pending = more = false;
  };

  /** Set text in one request, including paste, speech input and composed characters. */
  const setQuery = (value: string): void => {
    const next = value.trim() ? value : "";
    if (next === query && index) return;
    query = next;
    if (!query) { close(); paint(); report("", ""); return; }
    if (!index) { index = createIndex(); replace(); }
    search();
  };

  return {
    /** Sets the list's live source. */
    set(source: readonly ListGroup[]): void {
      groups = source;
      if (!query) { paint(); return; }
      replace();
      search();
    },
    /** Accepts the shared list's printable keys and query editing keys. */
    type(key: string): boolean {
      if ((key === "Escape" || key === "Backspace" || key === " ") && !query) return false;
      setQuery(key === "Escape" ? "" : key === "Backspace" ? Array.from(query).slice(0, -1).join("") : query + key);
      return true;
    },
    /** The exact query, so a companion field can follow keys typed on the list. */
    get query(): string { return query; },
    /** Accepts the current value from an explicit search field. */
    setQuery,
    /** Loads another window when the user nears the end of the current one. */
    more(): void { if (more && !pending) search(true); },
    dispose: close,
  };
}
