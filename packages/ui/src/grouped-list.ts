// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The grouped list: the one selectable list of items (containers, vaults, secrets, nodes, services), drawn as inset
 * cards of rows under quiet headings. The rows use the shared card and tint styles (`.ui-row-card`, `.ui-list-tint`)
 * and the shared row menu (right click, long press, swipe, context-menu key), so a list adds no input code of its own.
 *
 * The contract every list follows (docs/design, "Shared list selection"):
 * - there is exactly one selected row, shared by pointer, touch and keyboard;
 * - one arrow press selects one row, and a held key steps once per repeat; the selection is published in the same call,
 *   so a caller that updates dependent windows in `onSelect` updates them in the same frame. Nothing animates;
 * - Return and double click run the row's main action; Left and Right hand the keys to the parent or child window;
 * - the list keeps one tab stop: the selected row.
 *
 * `set` redraws; rows are matched by id, so focus and the open menu survive a refresh that keeps a row.
 */
import { createInsetGroup } from "./inset-group";
import { attachRowMenu, type RowAction, type RowMenu } from "./row-menu";

/** One row. `icon` is inner SVG markup on the shared 24 px grid; `mark` is ready-made markup (a host mark). */
export interface ListItem {
  id: string;
  title: string;
  /** The title drawn with more than words (chips in a sentence). `title` stays its words, for search and speech. */
  content?: () => Node;
  detail?: string;
  trailing?: string;
  icon?: string;
  mark?: string;
  /** A small status badge on the icon; the words for it belong in `detail` or `trailing`, never colour alone. */
  tone?: "ok" | "warn" | "danger" | "off";
}

/** Rows that share a heading; a group without a heading is a plain card. */
export interface ListGroup {
  id: string;
  heading?: string;
  items: readonly ListItem[];
}

/** What a list tells its owner. */
export interface GroupedListOptions {
  /** The listbox's accessible name. */
  label: string;
  /** The element menus and confirmations float over. */
  stage: HTMLElement;
  /** The selection moved to `id`. Runs synchronously, once per step. */
  onSelect(id: string, source: "pointer" | "keyboard"): void;
  /** Return or double click on a row. */
  onOpen?(id: string): void;
  /** Opens on one pointer click and ignores the second click of a double-click. */
  activateOnClick?: boolean;
  /** Consumes a search key. Return false to keep the normal list action. */
  onType?(key: string): boolean | void;
  /** Left or Right arrow: the owner moves the keys to the parent or child window. */
  onExit?(direction: "left" | "right"): void;
  /** The row's menu and swipe actions. */
  actions?(id: string): RowAction[];
  /** `false` keeps a sideways trackpad swipe for whatever scrolls sideways around the list (row-menu.ts `wheel`). */
  wheelSwipe?: boolean;
  /** The strip at the screen's left edge that starts no row swipe, in pixels (row-menu.ts `edge`). */
  swipeEdge?: number;
  /** A mouse press that moved far enough to be a drag of the row (touch uses the long-press menu instead). */
  onDragStart?(id: string, label: string, event: PointerEvent): void;
}

/** A built list. */
export interface GroupedList {
  readonly root: HTMLElement;
  readonly selected: string;
  set(groups: readonly ListGroup[], selected: string): void;
  /** Moves the selection without telling the owner (the owner is the one who knows). */
  select(id: string): void;
  /** Puts the keys on the selected row. */
  focus(): void;
  dispose(): void;
}

/** Travel before a mouse press on a row becomes a drag. */
const DRAG_SLOP = 6;

/** Builds a list; the caller mounts `root` and fills it with `set`. */
export function createGroupedList(options: GroupedListOptions): GroupedList {
  const root = document.createElement("div");
  root.className = "ui-grouped-list";
  root.setAttribute("role", "listbox");
  root.setAttribute("aria-label", options.label);
  const events = new AbortController();
  const { signal } = events;
  let selected = "";
  let drawn = "";

  const rows = (): HTMLElement[] => [...root.querySelectorAll<HTMLElement>(".ui-grouped-row")];
  const rowOf = (id: string): HTMLElement | undefined => rows().find((row) => row.dataset.id === id);
  const leafOf = (row: Element): HTMLElement => row.firstElementChild as HTMLElement;

  const paintSelection = (): void => {
    let any = false;
    for (const row of rows()) {
      const on = row.dataset.id === selected;
      any ||= on;
      row.dataset.selected = String(on);
      leafOf(row).setAttribute("aria-selected", String(on));
      leafOf(row).tabIndex = on ? 0 : -1;
    }
    // A list whose selection is filtered away still needs a tab stop.
    const first = rows()[0];
    if (!any && first) leafOf(first).tabIndex = 0;
  };

  const choose = (id: string, source: "pointer" | "keyboard"): void => {
    selected = id;
    paintSelection();
    options.onSelect(id, source);
  };

  const build = (item: ListItem): HTMLElement => {
    const row = document.createElement("div");
    row.className = "ui-grouped-row ui-list-tint";
    row.setAttribute("role", "none");
    row.dataset.id = item.id;
    const leaf = document.createElement("button");
    leaf.type = "button";
    leaf.className = "ui-grouped-leaf";
    leaf.setAttribute("role", "option");
    if (item.mark || item.icon) {
      const mark = document.createElement("span");
      mark.className = "ui-grouped-mark";
      mark.setAttribute("aria-hidden", "true");
      mark.innerHTML = item.mark ?? `<svg viewBox="0 0 24 24">${item.icon}</svg>`;
      if (item.tone) { const badge = document.createElement("span"); badge.className = "ui-grouped-badge"; badge.dataset.tone = item.tone; mark.append(badge); }
      leaf.append(mark);
    }
    const text = document.createElement("span");
    text.className = "ui-grouped-text";
    const title = document.createElement("span");
    title.className = "ui-grouped-title";
    if (item.content) { title.append(item.content()); title.setAttribute("aria-label", item.title); title.setAttribute("role", "img"); }
    else title.textContent = item.title;
    text.append(title);
    if (item.detail) { const detail = document.createElement("span"); detail.className = "ui-grouped-detail"; detail.textContent = item.detail; text.append(detail); }
    leaf.append(text);
    if (item.trailing) { const trailing = document.createElement("span"); trailing.className = "ui-grouped-trailing"; trailing.textContent = item.trailing; leaf.append(trailing); }
    row.append(leaf);
    return row;
  };

  root.addEventListener("click", (event) => {
    const row = (event.target as Element).closest<HTMLElement>(".ui-grouped-row");
    if (!row?.dataset.id || !(event.target as Element).closest(".ui-grouped-leaf")) return;
    // A click made by Return or Space belongs to the key handler below.
    if (event.detail === 0) return;
    leafOf(row).focus({ preventScroll: true });
    choose(row.dataset.id, "pointer");
    if (options.activateOnClick && event.detail === 1) options.onOpen?.(row.dataset.id);
  }, { signal });
  root.addEventListener("dblclick", (event) => {
    const row = (event.target as Element).closest<HTMLElement>(".ui-grouped-row");
    if (!options.activateOnClick && row?.dataset.id && (event.target as Element).closest(".ui-grouped-leaf")) options.onOpen?.(row.dataset.id);
  }, { signal });
  root.addEventListener("keydown", (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const row = (event.target as Element).closest<HTMLElement>(".ui-grouped-row");
    if (!row?.dataset.id) return;
    const list = rows().filter((item) => item.getClientRects().length > 0);
    const index = list.indexOf(row);
    if (options.onType && !event.isComposing
      && (event.key.length === 1 || event.key === "Backspace" || event.key === "Escape")
      && options.onType(event.key) !== false) {
      event.preventDefault();
      event.stopPropagation();
      return;
    }
    if (event.shiftKey) return;
    const step = event.key === "ArrowDown" ? index + 1 : event.key === "ArrowUp" ? index - 1
      : event.key === "Home" ? 0 : event.key === "End" ? list.length - 1 : undefined;
    if (step !== undefined) {
      event.preventDefault();
      event.stopPropagation();
      const next = list[Math.max(0, Math.min(list.length - 1, step))];
      if (!next?.dataset.id || next === row) return;
      leafOf(next).focus({ preventScroll: true });
      leafOf(next).scrollIntoView({ block: "nearest", inline: "nearest" });
      choose(next.dataset.id, "keyboard");
    } else if (event.key === "Enter") {
      event.preventDefault();
      if (event.repeat) return;
      if (row.dataset.id !== selected) choose(row.dataset.id, "keyboard");
      options.onOpen?.(row.dataset.id);
    } else if (event.key === " ") {
      event.preventDefault();
      if (!event.repeat) choose(row.dataset.id, "keyboard");
    } else if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
      event.preventDefault();
      event.stopPropagation();
      if (!event.repeat) options.onExit?.(event.key === "ArrowLeft" ? "left" : "right");
    }
  }, { signal });
  if (options.onDragStart) {
    root.addEventListener("pointerdown", (down) => {
      if (down.pointerType === "touch" || down.button !== 0) return;
      const row = (down.target as Element).closest<HTMLElement>(".ui-grouped-row");
      if (!row?.dataset.id) return;
      const stop = new AbortController();
      window.addEventListener("pointermove", (move) => {
        if (Math.hypot(move.clientX - down.clientX, move.clientY - down.clientY) < DRAG_SLOP) return;
        stop.abort();
        options.onDragStart!(row.dataset.id!, row.querySelector(".ui-grouped-title")?.textContent ?? "", move);
      }, { signal: stop.signal });
      window.addEventListener("pointerup", () => stop.abort(), { signal: stop.signal });
      window.addEventListener("pointercancel", () => stop.abort(), { signal: stop.signal });
    }, { signal });
  }

  let menu: RowMenu | undefined;
  if (options.actions) {
    menu = attachRowMenu(root, {
      stage: options.stage,
      ...(options.wheelSwipe === false ? { wheel: false } : {}),
      ...(options.swipeEdge ? { edge: options.swipeEdge } : {}),
      rowAt: (target) => target.closest<HTMLElement>(".ui-grouped-row") ?? undefined,
      actions: (row) => options.actions!(row.dataset.id ?? ""),
      anchorOf: leafOf,
      labelOf: (row) => row.querySelector(".ui-grouped-title"),
    });
  }

  return {
    root,
    get selected() { return selected; },
    set(groups, next) {
      selected = next;
      const signature = JSON.stringify(groups);
      if (signature !== drawn) {
        drawn = signature;
        const focused = root.contains(document.activeElement) ? (document.activeElement as Element).closest<HTMLElement>(".ui-grouped-row")?.dataset.id : undefined;
        root.replaceChildren(...groups.map((group) => {
          const { root: section, card } = createInsetGroup(group.heading);
          card.setAttribute("role", "presentation");
          card.append(...group.items.map(build));
          return section;
        }));
        if (focused) { const row = rowOf(focused); if (row) leafOf(row).focus({ preventScroll: true }); }
      }
      paintSelection();
    },
    select(id) { selected = id; paintSelection(); rowOf(id)?.scrollIntoView({ block: "nearest", inline: "nearest" }); },
    focus() {
      const row = rowOf(selected) ?? rows()[0];
      if (row) leafOf(row).focus({ preventScroll: true });
    },
    dispose() { events.abort(); menu?.dispose(); root.remove(); },
  };
}
