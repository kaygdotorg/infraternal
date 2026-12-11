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
 *
 * Two opt-in extras serve lists the user arranges. The phone's Tab bar page used them; since D487 removed it, no product page does:
 * - `toggle` on an item adds a switch at the row's end and `onToggle` hears it; returning `false` refuses the change and the switch goes back;
 * - `onReorder` lets a row be dragged to another place, in its own group or into another. A mouse starts after a few pixels; a finger starts
 *   after a still press of {@link HOLD} ms, so a scroll is never taken for a drag. The list only reports where the row was dropped; the owner
 *   changes its data and calls `set`. A press holds a timer only while it lasts: nothing runs when the list is idle.
 */
import { createInsetGroup } from "./inset-group";
import { attachRowMenu, type RowAction, type RowMenu } from "./row-menu";
import { enhanceSwitch } from "./switch";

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
  /** A switch at the end of the row. `label` is what it says to assistive technology ("Show Docs in the tab bar"). */
  toggle?: { on: boolean; label: string };
  /**
   * The row can't do anything now: it is drawn in the shared disabled text colour and marked `aria-disabled`, and stays
   * focusable so its `detail` (which should say why) is read. The owner's `onOpen` still runs; it decides to do nothing.
   */
  disabled?: boolean;
}

/** Rows that share a heading; a group without a heading is a plain card. */
export interface ListGroup {
  id: string;
  heading?: string;
  items: readonly ListItem[];
  /** A quiet line shown while the group has no rows. It also gives a dragged row somewhere to land. */
  empty?: string;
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
  /**
   * The selection fill marks only the row the owner names with `mark` (the one whose page is open beside the list), never just
   * the row that holds the keys. A list whose rows open beside it sets this, so a row is filled only while its page is open
   * (TASTE "One selection mark"); the keys' row still takes the tab stop, and shows a ring only under Tab.
   */
  fillMarkedOnly?: boolean;
  /** `false` keeps a sideways trackpad swipe for whatever scrolls sideways around the list (row-menu.ts `wheel`). */
  wheelSwipe?: boolean;
  /** The strip at the screen's left edge that starts no row swipe, in pixels (row-menu.ts `edge`). */
  swipeEdge?: number;
  /** A mouse press that moved far enough to be a drag of the row (touch uses the long-press menu instead). */
  onDragStart?(id: string, label: string, event: PointerEvent): void;
  /** A row's switch changed. Return `false` to refuse; the switch then returns to its old state. */
  onToggle?(id: string, on: boolean): boolean | void;
  /** A row was dropped at `index` among the rows of `group` (not counting the dragged row). The owner updates its data and calls `set`. */
  onReorder?(id: string, to: { group: string; index: number }): void;
}

/** A built list. */
export interface GroupedList {
  readonly root: HTMLElement;
  readonly selected: string;
  set(groups: readonly ListGroup[], selected: string): void;
  /** Moves the selection without telling the owner (the owner is the one who knows). */
  select(id: string): void;
  /** With `fillMarkedOnly`: names the row whose page is open beside the list, "" for none. The fill and `aria-selected` follow it. */
  mark(id: string): void;
  /** Puts the keys on the selected row. */
  focus(): void;
  dispose(): void;
}

/** Travel before a mouse press on a row becomes a drag. */
const DRAG_SLOP = 6;
/** A still finger-press this long (ms) picks a row up for `onReorder`; moving before it means the user is scrolling. */
export const HOLD = 250;
/** How far a finger may drift during the hold before the press is a scroll instead. */
const HOLD_SLOP = 10;

/** Builds a list; the caller mounts `root` and fills it with `set`. */
export function createGroupedList(options: GroupedListOptions): GroupedList {
  const root = document.createElement("div");
  root.className = "ui-grouped-list";
  root.setAttribute("role", "listbox");
  root.setAttribute("aria-label", options.label);
  const events = new AbortController();
  const { signal } = events;
  let selected = "";
  /** With `fillMarkedOnly`, the row the owner says is open beside the list. */
  let marked = "";
  let drawn = "";

  const rows = (): HTMLElement[] => [...root.querySelectorAll<HTMLElement>(".ui-grouped-row")];
  const rowOf = (id: string): HTMLElement | undefined => rows().find((row) => row.dataset.id === id);
  const leafOf = (row: Element): HTMLElement => row.firstElementChild as HTMLElement;

  const paintSelection = (): void => {
    let any = false;
    for (const row of rows()) {
      const on = row.dataset.id === selected;
      any ||= on;
      // The fill and `aria-selected` say what is shown; the tab stop says where the keys are. They are the same row unless the
      // owner fills only what it marked.
      const filled = options.fillMarkedOnly ? row.dataset.id === marked && marked !== "" : on;
      row.dataset.selected = String(filled);
      leafOf(row).setAttribute("aria-selected", String(filled));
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
    if (item.disabled) leaf.setAttribute("aria-disabled", "true");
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
    if (item.toggle) {
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = item.toggle.on;
      input.setAttribute("aria-label", item.toggle.label);
      enhanceSwitch(input);
      row.dataset.toggle = "";
      row.append(input);
    }
    return row;
  };

  root.addEventListener("change", (event) => {
    const input = event.target as HTMLInputElement;
    const row = input.closest<HTMLElement>(".ui-grouped-row");
    if (!row?.dataset.id || !input.classList.contains("ui-switch")) return;
    if (options.onToggle?.(row.dataset.id, input.checked) === false) {
      input.checked = !input.checked;
      input.setAttribute("aria-checked", String(input.checked));
    }
  }, { signal });

  // ---- reorder by drag ---------------------------------------------------------------------------------------------------
  let swallowClickUntil = 0;
  let dragging = false;
  /** The place under a pointer height: the group, and how many other rows lie above it. Falls to the nearest group in a gap. */
  const placeAt = (y: number, dragged: HTMLElement): { section: HTMLElement; index: number; others: HTMLElement[] } | undefined => {
    const sections = [...root.children].filter((child): child is HTMLElement => child instanceof HTMLElement && child.dataset.group !== undefined);
    let best: HTMLElement | undefined, distance = Infinity;
    for (const section of sections) {
      const box = section.getBoundingClientRect();
      const gap = y < box.top ? box.top - y : y > box.bottom ? y - box.bottom : 0;
      if (gap < distance) { distance = gap; best = section; }
    }
    if (!best) return undefined;
    const others = [...best.querySelectorAll<HTMLElement>(".ui-grouped-row")].filter((row) => row !== dragged);
    const index = others.filter((row) => { const box = row.getBoundingClientRect(); return box.top + box.height / 2 < y; }).length;
    return { section: best, index, others };
  };
  /** Removes the drop line and the drop outline, wherever they are. */
  const clearMarks = (): void => {
    for (const mark of root.querySelectorAll("[data-drop],[data-drop-into]")) { mark.removeAttribute("data-drop"); mark.removeAttribute("data-drop-into"); }
  };
  /** Shows where a drop at `place` would land: a line before or after a row, or an outline round an empty group. */
  const mark = (place: NonNullable<ReturnType<typeof placeAt>>): void => {
    clearMarks();
    const { others, index, section } = place;
    if (others.length === 0) section.dataset.dropInto = "";
    else if (index < others.length) others[index]!.dataset.drop = "before";
    else others[others.length - 1]!.dataset.drop = "after";
  };
  /** Starts the drag of `row` from the press `down` and follows the pointer until it lifts. */
  const lift = (row: HTMLElement, down: PointerEvent): void => {
    dragging = true;
    root.dataset.reordering = "";
    row.dataset.dragging = "";
    try { root.setPointerCapture(down.pointerId); } catch { /* the press already ended */ }
    const stop = new AbortController();
    /** Ends the drag. A drop (`true`) reports the place under `lastY` to the owner; a cancel (`false`) puts the row back and reports nothing. */
    const finish = (drop: boolean, lastY: number): void => {
      stop.abort();
      const place = drop ? placeAt(lastY, row) : undefined;
      clearMarks();
      delete row.dataset.dragging;
      row.style.removeProperty("transform");
      delete root.dataset.reordering;
      dragging = false;
      swallowClickUntil = performance.now() + 400;
      if (place && row.dataset.id) options.onReorder!(row.dataset.id, { group: place.section.dataset.group ?? "", index: place.index });
    };
    let y = down.clientY;
    root.addEventListener("pointermove", (move) => {
      y = move.clientY;
      row.style.transform = `translateY(${move.clientY - down.clientY}px)`;
      const place = placeAt(y, row);
      if (place) mark(place);
    }, { signal: stop.signal });
    root.addEventListener("pointerup", () => finish(true, y), { signal: stop.signal });
    root.addEventListener("pointercancel", () => finish(false, y), { signal: stop.signal });
    root.addEventListener("lostpointercapture", () => { if (dragging) finish(false, y); }, { signal: stop.signal });
    window.addEventListener("keydown", (key) => { if (key.key === "Escape") finish(false, y); }, { signal: stop.signal });
  };
  if (options.onReorder) {
    // A held finger must not scroll the page once the row is picked up; the browser decides that at the first move, so it is stopped here.
    root.addEventListener("touchmove", (event) => { if (dragging) event.preventDefault(); }, { signal, passive: false });
    root.addEventListener("click", (event) => { if (performance.now() < swallowClickUntil) { event.stopPropagation(); event.preventDefault(); } }, { signal, capture: true });
    root.addEventListener("contextmenu", (event) => { if (dragging || performance.now() < swallowClickUntil) event.preventDefault(); }, { signal });
    root.addEventListener("pointerdown", (down) => {
      if (down.button !== 0 || dragging) return;
      const target = down.target as Element;
      const row = target.closest<HTMLElement>(".ui-grouped-row");
      if (!row?.dataset.id || target.closest(".ui-switch")) return;
      const stop = new AbortController();
      const end = (): void => { stop.abort(); window.clearTimeout(timer); };
      let timer = 0;
      if (down.pointerType === "mouse") {
        window.addEventListener("pointermove", (move) => {
          if (Math.hypot(move.clientX - down.clientX, move.clientY - down.clientY) < DRAG_SLOP) return;
          end();
          lift(row, down);
        }, { signal: stop.signal });
      } else {
        timer = window.setTimeout(() => { end(); lift(row, down); }, HOLD);
        window.addEventListener("pointermove", (move) => {
          if (Math.hypot(move.clientX - down.clientX, move.clientY - down.clientY) > HOLD_SLOP) end();
        }, { signal: stop.signal });
      }
      window.addEventListener("pointerup", end, { signal: stop.signal });
      window.addEventListener("pointercancel", end, { signal: stop.signal });
    }, { signal });
  }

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
    // A row's switch is a native control: Space belongs to it (it flips the switch), so the list neither selects nor searches on that key.
    if (event.key === " " && (event.target as Element).closest(".ui-switch")) return;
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
        // The rows change: an open row menu floats over the stage, outside this list, and its actions were made for the
        // rows it was opened on (a copy action holds its value), so it closes rather than outliving them.
        menu?.close();
        const focused = root.contains(document.activeElement) ? (document.activeElement as Element).closest<HTMLElement>(".ui-grouped-row")?.dataset.id : undefined;
        root.replaceChildren(...groups.map((group) => {
          const { root: section, card } = createInsetGroup(group.heading);
          section.dataset.group = group.id;
          card.setAttribute("role", "presentation");
          card.append(...group.items.map(build));
          if (group.items.length === 0 && group.empty) {
            const empty = document.createElement("div");
            empty.className = "ui-grouped-empty";
            empty.textContent = group.empty;
            card.append(empty);
          }
          return section;
        }));
        if (focused) { const row = rowOf(focused); if (row) leafOf(row).focus({ preventScroll: true }); }
      }
      paintSelection();
    },
    select(id) { selected = id; paintSelection(); rowOf(id)?.scrollIntoView({ block: "nearest", inline: "nearest" }); },
    mark(id) { if (id === marked) return; marked = id; paintSelection(); },
    focus() {
      const row = rowOf(selected) ?? rows()[0];
      if (row) leafOf(row).focus({ preventScroll: true });
    },
    dispose() { events.abort(); menu?.dispose(); root.remove(); },
  };
}
