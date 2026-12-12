/** Draws desktop window columns and compact pages using the same stable frame elements. */
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { createSplitHandle, type SplitHandle } from "../../../../packages/ui/src/split-handle";
import { createFlip } from "../canvas/layout/flip";
import { samePlace, type LayoutOperation, type ShellDestination, type ShellArrangement, type ShellDivider, type ShellLayout, type ShellPlace, type ShellTarget, type ShellWindow } from "./layout";
import { hasTrailingHandle, nearestColumn, previewStrip, projectStrip, type StripDrop, type StripFrame, type StripRect, type StripResize } from "./layout-geometry";
import { paintSideFade } from "./side-fade";
import { bindStripWheel } from "./strip-wheel";
import { startWindowDrag } from "./window-drag";

/** Near an edge of the row, in pixels, a drag scrolls it by this much each frame. */
const EDGE_PX = 56, NUDGE_PX = 18;
/**
 * After this many animation frames with the row standing still, a glide is over: it got where it was headed, or the browser
 * dropped it. A running glide moves the row on every frame; the margin covers a slow first frame after a window opens.
 */
const STILL_FRAMES = 6;
/** How much of a column's side, in pixels, takes a floating card. */
const CARD_EDGE_PX = 42;

/** The composition root supplies its real frames and workspace targets. */
export interface StripHost {
  readonly layout: ShellLayout;
  compact(): boolean;
  window(item: ShellWindow): HTMLElement | undefined;
  minWidth(item: ShellWindow): number;
  minHeight(): number;
  /** The width of a list: a dragged window and the place of a new column are drawn at it. */
  listWidth(): number;
  /** Sideways wheel events over this element move the row. */
  readonly stage: HTMLElement;
  /** The workspace rows of the sidebar, where they are now and the words for a drop on each. Read once per drag. */
  workspaceRows?(): { id: string; rect: DOMRect; label: string }[];
  addToWorkspace?(target: ShellTarget, id: string): void;
  refuse?(message: string): void;
  /**
   * Says, after each placement, whether a window has room to split: half its drawn width (or height) is still at least the least
   * width of its kind (or the least height). The shell hides the split controls that would do nothing (window-controls.ts). It is the
   * drawn size, not the column's saved fraction: a lone window fills the row whatever its fraction says (#691).
   */
  fitted?(item: ShellWindow, room: { readonly right: boolean; readonly down: boolean }): void;
}

/** One strip mount can be updated in place until the signed-in shell ends. */
export interface ShellStrip {
  readonly root: HTMLElement;
  update(): void;
  /**
   * Brings a window into view: its column to its snap, unless the column is already whole on screen, and the window within its
   * column. `smooth` glides there (a pointer's choice); without it the move is instant (a key's).
   */
  reveal(id: string, smooth?: boolean): void;
  bindTitle(element: HTMLElement, id: string): () => void;
  dragTarget(event: PointerEvent, target: ShellTarget, label?: string): void;
  /** Shows where a floating card would dock while it is dragged, and gives the place when it is let go at a column's edge. */
  dragCard(event: PointerEvent, drop: (destination: ShellDestination) => void): void;
  /** Moves every window from its old place to its new one around a change made with a pointer. */
  glide(change: () => void): void;
  dispose(): void;
}

/** The separator's position, visible limits and edit ratios at the start of a drag. */
interface DividerBox {
  readonly divider: ShellDivider;
  readonly axis: "x" | "y";
  readonly parent: HTMLElement;
  readonly x: number;
  readonly y: number;
  readonly length: number;
  readonly value: number;
  readonly total: number;
  readonly weight: number;
  readonly minimum: number;
  readonly nextMinimum: number;
}

/** The shared handle plus its changing geometry. */
interface DrawnHandle { box: DividerBox; readonly handle: SplitHandle }

/** Copy a box to physical positions within its parent without a resting transform. */
function position(element: HTMLElement, { x, y, width, height }: StripRect): void {
  const style = element.style;
  style.left = `${x}px`;
  style.top = `${y}px`;
  style.width = `${width}px`;
  style.height = `${height}px`;
}

/** Keep a node in its existing parent when focus and sizes change. */
function parent(node: HTMLElement, container: HTMLElement): void {
  if (node.parentElement !== container) container.append(node);
}

/** A split adds a window and divides a previous column width or row share. */
function divides(previous: ShellArrangement, next: ShellArrangement): boolean {
  const count = (layout: ShellArrangement): number => layout.columns.reduce((sum, column) => sum + column.windows.length, 0);
  if (count(next) !== count(previous) + 1) return false;
  const columns = new Map(next.columns.map((column) => [column.id, column]));
  return previous.columns.some((column) => {
    const updated = columns.get(column.id);
    if (!updated) return false;
    if (updated.width < column.width) return true;
    const shares = new Map(updated.windows.map(({ id, share }) => [id, share]));
    return column.windows.some(({ id, share }) => (shares.get(id) ?? share) < share);
  });
}

/** Mount the native scrolling strip and connect its finite gestures to the layout. */
export function mountShellStrip(host: StripHost): ShellStrip {
  const root = document.createElement("div");
  const track = document.createElement("div");
  const covering = document.createElement("div");
  root.className = "sh-window-strip";
  track.className = "sh-window-track";
  covering.className = "sh-column";
  covering.hidden = true;
  track.append(covering);
  root.append(track);
  const columns = new Map<string, HTMLElement>();
  const handles = new Map<string, DrawnHandle>();
  const events = new AbortController();
  const { signal } = events;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const flip = createFlip(() => 1, () => undefined);
  let frame: StripFrame;
  let lastPlace: ShellPlace | undefined;
  let lastLayout: ShellArrangement | undefined;
  let sizing: { place: ShellPlace; box: DividerBox; resize?: StripResize } | undefined;
  let scrollTimer: ReturnType<typeof setTimeout> | undefined;
  let cancelDrag: (() => void) | undefined;
  let suppressClick = false;
  let parted: number | undefined;
  /** How far from the row's left edge, in pixels, the closed sidebar's "Show sidebar" button reaches; set in `update`. */
  let reach = 0;
  /**
   * Where a smooth `reveal` is gliding the row to, until the row gets there or a person moves it. The browser drops a
   * glide it is running when it scrolls for any other reason, and it does so for every key typed into a field inside the
   * row: it brings the caret into view, which aborts the glide even when the caret needs no scrolling (Chromium 158). A new
   * window that gives a field the keys and is typed into at once was left where the glide stopped, cut off at the screen's
   * edge, for good (#830, 2026-12-12). Keeping the aim lets the row finish the glide itself (see `finishGlide`).
   */
  let aim: number | undefined;
  /** Whether `settled` already sent the current glide on once after it stopped short. */
  let aimRetried = false;
  /** Which `watchGlide` is current; an older one stops at its next frame. */
  let glideWatch = 0;

  /** Apply a stable-ID action and keep the generated slot IDs separate from resource IDs. */
  function apply(operation: LayoutOperation, place = host.layout.current().current): boolean {
    return host.layout.commit({ type: "arrange", place, operation }).changed;
  }

  /** Number of visible pixels occupied by the first side at the start of a resize. */
  function limit(box: DividerBox, value: number): number {
    return Math.max(1, Math.min(Math.max(box.minimum, box.total - box.nextMinimum), Math.max(box.minimum, value)));
  }

  /** Translate one shared handle's pixel measurement into sizes for the arrangement. */
  function resizeAt(box: DividerBox, px: number): StripResize {
    const value = limit(box, px);
    const first = Math.max(1e-6, box.weight * (value / Math.max(1, box.total)));
    return box.divider.type === "column"
      ? { divider: box.divider, first }
      : { divider: box.divider, first, second: Math.max(1e-6, box.weight - first) };
  }

  /** Commit only after the pointer is released or a keyboard step finishes. */
  function finishResize(): void {
    const done = sizing;
    sizing = undefined;
    if (!done?.resize) return;
    apply({ type: "resize", ...done.resize }, done.place);
    update();
  }

  /** Create a separator once per adjacent pair, even when its edge moves. */
  function divider(key: string, box: DividerBox, live: Set<string>): void {
    live.add(key);
    let drawn = handles.get(key);
    if (!drawn) {
      const read = (): DividerBox => handles.get(key)?.box ?? box;
      const handle = createSplitHandle({
        axis: box.axis, label: box.axis === "x" ? "Column width" : "Window height",
        value: () => read().value,
        min: () => read().minimum,
        max: () => Math.max(read().minimum, read().total - read().nextMinimum),
        begin() { sizing = { place: host.layout.current().current, box: read() }; },
        change(px, source) {
          if (!sizing || Math.abs(px - sizing.box.value) < 0.5 && !sizing.resize) return;
          sizing.resize = resizeAt(sizing.box, px);
          if (source === "pointer") update();
        },
        end: finishResize,
        reset() {
          const next = resizeAt(read(), read().total / 2);
          const from = flip.measure(track.querySelectorAll<HTMLElement>(".sh-column > .ui-window"));
          apply({ type: "resize", ...next });
          update();
          flip.play(from, true);
        },
        snaps: () => [read().total / 3, read().total / 2, (read().total * 2) / 3],
        snapRadius: () => 10,
      });
      handle.root.classList.add("sh-window-divider");
      drawn = { box, handle };
      handles.set(key, drawn);
    }
    drawn.box = box;
    const element = drawn.handle.root;
    parent(element, box.parent);
    element.style.left = `${box.x}px`;
    element.style.top = `${box.y}px`;
    if (box.axis === "x") element.style.height = `${box.length}px`;
    else element.style.width = `${box.length}px`;
    drawn.handle.sync();
  }

  /** Ends the flight of a window going back to its place, if one runs (see `glide`). */
  let flight: (() => void) | undefined;

  /** Place frames without rebuilding their bodies when they become hidden or move to another stack. */
  function update(): void {
    // A window still flying back is screen-fixed with a box of its own; it takes its place in the column again before anything is placed.
    flight?.();
    const layout = host.layout.active();
    const place = host.layout.current().current;
    const placeChanged = !lastPlace || !samePlace(place, lastPlace);
    lastPlace = place;
    if (placeChanged) {
      cancelDrag?.();
      sizing = undefined;
    }
    const animate = !placeChanged && !sizing && !host.compact() && !reduced.matches
      && lastLayout && lastLayout !== layout && divides(lastLayout, layout)
      ? flip.measure(track.querySelectorAll<HTMLElement>(".sh-column > .ui-window")) : undefined;
    lastLayout = layout;
    const minHeight = host.minHeight();
    // A window's minimum width depends on what it shows (its section and kind), not on which window it is: read once per kind. Each read
    // resolves a style property, and a row of same-kind windows asked for it once each, on every update.
    const minimums = new Map<string, number>();
    const byKind = new Map<string, number>();
    for (const column of layout.columns) for (const item of column.windows) {
      const kind = `${item.target.section}\u0000${item.target.kind}`;
      let width = byKind.get(kind);
      if (width === undefined) byKind.set(kind, width = host.minWidth(item));
      minimums.set(item.id, width);
    }
    const minWidth = (item: ShellWindow): number => minimums.get(item.id) ?? 0;
    frame = projectStrip(layout, {
      width: root.clientWidth, height: root.clientHeight,
      minHeight, compact: host.compact(), minWidth,
    }, sizing?.resize);
    const previousCover = !covering.hidden;
    covering.hidden = !frame.covering;
    // The reach of the "Show sidebar" button over the row's left edge: a 2 rem button and a little room (the row has no inset since
    // windows always use the Lines edges, #803). Read once per update.
    reach = 2.5 * (Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 16);
    track.toggleAttribute("data-lone", layout.columns.length === 1 && layout.columns[0]!.windows.length === 1);
    track.style.width = `${frame.surface.width + frame.overflow}px`;
    const usedColumns = new Set<string>();
    const usedHandles = new Set<string>();
    let nextElement = track.firstElementChild;
    for (const [index, column] of layout.columns.entries()) {
      usedColumns.add(column.id);
      let element = columns.get(column.id);
      if (!element) {
        element = document.createElement("div");
        element.className = "sh-column";
        columns.set(column.id, element);
      }
      if (element !== nextElement) track.insertBefore(element, nextElement);
      nextElement = element.nextElementSibling;
      const box = frame.columns[index];
      element.hidden = !box;
      if (box) position(element, box.rect);
      for (const [row, window] of column.windows.entries()) {
        const node = host.window(window);
        if (!node) continue;
        let drawn: StripRect | undefined;
        if (frame.covering?.window.id === window.id) {
          position(covering, frame.covering.rect);
          parent(node, covering);
          position(node, drawn = frame.covering.rect);
        } else {
          parent(node, element);
          const item = box?.windows[row];
          if (item && box) position(node, drawn = { ...item.rect, x: 0, y: item.rect.y - box.rect.y });
        }
        if (drawn) host.fitted?.(window, { right: drawn.width / 2 >= minWidth(window), down: drawn.height / 2 >= minHeight });
      }
      if (!box || column.windows.some(({ provisional }) => provisional)) continue;
      const next = frame.columns[index + 1];
      const pair = next && frame.overflow < 1;
      const nextColumn = layout.columns[index + 1];
      // The last column's own right edge has a handle only when that column is at least a screen wide, alone on the row's
      // last screen (layout-geometry.ts `hasTrailingHandle`); the handle then never goes below a screen, where widening
      // would begin, so a drag never jumps. Any other last column's right edge is the screen's edge at rest, as in a row that
      // fits. Every other edge is drawn at its layout width, so the pointer's place is the width it saves, one to one.
      const trailing = !next && hasTrailingHandle(frame);
      const minimum = Math.max(...column.windows.map(minWidth), trailing ? frame.surface.width : 0);
      if (next || trailing) divider(`col:${column.id}${pair ? `:${next.id}` : ""}`, {
        divider: pair ? { type: "columns", first: column.id, second: next.id } : { type: "column", first: column.id },
        axis: "x", parent: track, x: box.rect.x + box.rect.width, y: box.rect.y, length: box.rect.height,
        value: box.rect.width, total: pair ? box.rect.width + next.rect.width : frame.surface.width,
        weight: pair ? column.width + nextColumn!.width : 1, minimum,
        nextMinimum: pair ? Math.max(...nextColumn!.windows.map(minWidth)) : 0,
      }, usedHandles);
      for (let row = 0; row + 1 < box.windows.length; row++) {
        const top = box.windows[row]!;
        const bottom = box.windows[row + 1]!;
        divider(`row:${top.window.id}:${bottom.window.id}`, {
          divider: { type: "stack", first: top.window.id, second: bottom.window.id },
          axis: "y", parent: element, x: 0, y: top.rect.y - box.rect.y + top.rect.height, length: box.rect.width,
          value: top.rect.height, total: top.rect.height + bottom.rect.height, weight: top.window.share + bottom.window.share,
          minimum: minHeight, nextMinimum: minHeight,
        }, usedHandles);
      }
    }
    for (const [id, element] of columns) if (!usedColumns.has(id)) { element.remove(); columns.delete(id); }
    for (const [key, drawn] of handles) if (!usedHandles.has(key)) { drawn.handle.dispose(); handles.delete(key); }
    if (!frame.covering && (placeChanged || previousCover || root.scrollLeft > frame.overflow)) {
      aim = undefined;
      root.scrollLeft = frame.scroll;
    }
    fadeSides();
    if (animate) flip.play(animate, true, { visualDuration: 0.2 });
  }

  /**
   * Fades the content of the columns that the row's edges cut, and marks every column under the closed sidebar's "Show sidebar"
   * button (`data-first`), whose top window's header makes room for it (shell.css). Those are the columns that reach into the button's
   * span at the row's visible left edge, wherever the row is scrolled to: never simply the first column, which can be scrolled out of
   * view (#691, owner 2026-12-08: the button was drawn over the title pill). When the row is scrolled so that one column shows only a
   * sliver, the next one also starts under the button, so both are marked. A maximised window marks none: the button is hidden while one
   * covers the row (`data-covered`). The positions come from the layout, so nothing is measured.
   */
  function fadeSides(): void {
    // A maximised window covers the app and is cut by nothing: a mask written while it stood at the row's edge must not stay on it (#691).
    if (frame.covering) paintSideFade(covering, 0, 0);
    const scrolls = frame.overflow >= 1 && !frame.covering && !host.compact();
    const at = scrolls ? root.scrollLeft : 0;
    const under = new Set<string>();
    for (const box of frame.columns) {
      const element = columns.get(box.id);
      if (element) paintSideFade(element, scrolls ? at - box.rect.x : 0, scrolls ? box.rect.x + box.rect.width - at - frame.surface.width : 0);
      const left = box.rect.x - at;
      if (!frame.covering && left < reach && left + box.rect.width > 0) under.add(box.id);
    }
    for (const [id, element] of columns) if (element.hasAttribute("data-first") !== under.has(id)) element.toggleAttribute("data-first", under.has(id));
  }

  /** Saving scroll once at a snap avoids a write or render for every native scroll event. */
  function settled(): void {
    if (!frame?.overflow || sizing || cancelDrag || wheeling()) return;
    // A glide that something else cut short goes on to where it was headed, not to whichever column is nearest. It goes on
    // once: a second stop short (the row changed under it) leaves no aim behind for a later key to jump back to.
    if (aim !== undefined) {
      const left = Math.min(aim, frame.overflow);
      const again = !aimRetried && Math.abs(root.scrollLeft - left) > 1;
      aim = again ? left : undefined;
      aimRetried = again;
      if (again) {
        root.scrollTo({ left, behavior: reduced.matches ? "instant" : "smooth" });
        watchGlide();
        return;
      }
    }
    const column = nearestColumn(frame, root.scrollLeft);
    if (!column) return;
    if (Math.abs(root.scrollLeft - column.snap) > 1) {
      root.scrollTo({ left: column.snap, behavior: reduced.matches ? "instant" : "smooth" });
      return;
    }
    apply({ type: "scroll", id: column.id });
  }
  const wheeling = bindStripWheel({
    stage: host.stage, row: root, signal, settled, reduced: () => reduced.matches,
    rests: () => !frame?.overflow || frame.covering || host.compact() ? [] : [...new Set(frame.columns.map(({ snap }) => snap))],
  });
  /**
   * A key pressed in the row while a glide runs ends the glide at once, where it was headed. The key is the person's action
   * and keys never animate (TASTE); and the row then stands still before the browser brings the caret into view, so the
   * browser has no glide to drop. Finishing it later (in `settled`) would not do: a glide dropped before its first frame
   * scrolls nothing and so ends with no `scrollend`.
   */
  function finishGlide(): void {
    if (aim === undefined) return;
    const left = aim;
    aim = undefined;
    root.scrollTo({ left, behavior: "instant" });
  }
  /**
   * Drops the aim once the glide is over, whichever way it ended. A glide the browser drops before its first frame scrolls
   * nothing and so ends with no `scrollend`; without this its aim stayed, and a key pressed in the row much later jumped the
   * row back to it (review of jsec-strip, #830). The row standing still for `STILL_FRAMES` frames is the end.
   */
  function watchGlide(): void {
    const watch = ++glideWatch;
    let last = root.scrollLeft, still = 0;
    const tick = (): void => {
      if (watch !== glideWatch || aim === undefined || signal.aborted) return;
      const now = root.scrollLeft;
      if (Math.abs(now - last) > 0.1) { last = now; still = 0; } else still += 1;
      if (still >= STILL_FRAMES) { aim = undefined; return; }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
  /** A person moving the row takes it over: the glide's aim is dropped, and the row settles wherever they leave it. */
  function dropAim(): void { aim = undefined; }
  root.addEventListener("keydown", finishGlide, { signal, capture: true });
  // Text put in without a key (paste from a menu, dictation) brings the caret into view as well.
  root.addEventListener("beforeinput", finishGlide, { signal, capture: true });
  host.stage.addEventListener("wheel", dropAim, { signal, capture: true, passive: true });
  // A press on the row's own scrollbar or a touch can move it; a mouse press on a window's content (such as a click into the
  // new window's field mid-glide) cannot, and keeps the aim.
  root.addEventListener("pointerdown", (event) => { if (event.target === root || event.pointerType === "touch") dropAim(); }, { signal, capture: true, passive: true });
  root.addEventListener("scroll", () => { if (frame) fadeSides(); }, { signal, passive: true });
  if (Reflect.has(root, "onscrollend")) root.addEventListener("scrollend", settled, { signal });
  else root.addEventListener("scroll", () => {
    if (scrollTimer !== undefined) clearTimeout(scrollTimer);
    scrollTimer = setTimeout(settled, 100);
  }, { signal, passive: true });
  const observed = new ResizeObserver(update);
  observed.observe(root);

  /** The name on a window's pill, for the words of a drop. */
  function named(id: string): string {
    const item = host.layout.active().columns.flatMap(({ windows }) => windows).find((window) => window.id === id);
    return (item && host.window(item)?.querySelector(".ui-window-host")?.textContent) || "this window";
  }

  /** Columns at and after `index` step aside, so the row shows where the window will go. */
  function part(index?: number): void {
    if (index === parted) return;
    parted = index;
    const first = index === undefined ? undefined : frame.columns[index];
    for (const [at, { id }] of frame.columns.entries()) {
      const column = columns.get(id);
      if (column) column.style.translate = first && at >= index! ? `${insertWidth()}px 0` : "";
    }
    for (const { box, handle } of handles.values()) if (box.parent === track) {
      handle.root.style.translate = first && box.x >= first.rect.x ? `${insertWidth()}px 0` : "";
    }
  }

  /** How wide a new column's place is drawn. */
  function insertWidth(): number { return Math.min(host.listWidth(), frame.surface.width / 4); }

  /** Perform a real drop after confirming it still has a usable destination. */
  function commitDrop(drop: StripDrop, place: ShellPlace, window?: ShellWindow, target?: ShellTarget): void {
    const item = window?.target ?? target;
    if (!item) return;
    if (drop.type === "workspace") { host.addToWorkspace?.(item, drop.id); return; }
    if (drop.type === "maximise") { if (window) apply({ type: "maximise", id: window.id }, place); return; }
    const column = crypto.randomUUID();
    const changed = window ? apply({ type: "move", id: window.id, column, to: drop.destination }, place)
      : apply({ type: "insert", id: crypto.randomUUID(), target: item, column, to: drop.destination }, place);
    if (changed) update();
    else host.refuse?.("This window cannot move there.");
  }

  /** The words for a place in the row. */
  function words(drop: StripDrop, moving: boolean): string {
    if (drop.type !== "layout") return "Maximise";
    const { destination } = drop;
    if (destination.type === "before" || destination.type === "end") return "New column here";
    const name = named(destination.anchor);
    if (destination.type === "centre") return `${moving ? "Swap with" : "Replace"} ${name}`;
    return `Put ${destination.type} ${name}`;
  }

  /** Start a pointer-owned drag. The guard keeps all unrelated controls quiet until release. */
  function drag(first: PointerEvent, moving?: ShellWindow, target?: ShellTarget, label?: string, card?: (to: ShellDestination) => void): void {
    if (cancelDrag || host.compact() || !root.isConnected || !frame) return;
    aim = undefined;
    const place = host.layout.current().current;
    let drop: StripDrop | undefined;
    // Everything a move needs is measured when the drag starts, and again only if the page or a scroll changes it: a move
    // reads no layout, so it can never force one (#691, D427).
    const measure = () => ({
      area: root.getBoundingClientRect(), scroll: root.scrollLeft,
      tops: new Map([...columns].map(([id, column]) => [id, column.scrollTop])),
      rows: card ? [] : host.workspaceRows?.() ?? [], insert: insertWidth(),
    });
    let known: ReturnType<typeof measure> | undefined = measure();
    const geometry = (): ReturnType<typeof measure> => known ??= measure();
    const watched = new AbortController();
    /** What scrolled is read again for the next frame; the row itself keeps its own number, which the drag writes. */
    const stale = (event: Event): void => { if (event.target !== root) known = undefined; else if (known) known.scroll = root.scrollLeft; };
    window.addEventListener("resize", stale, { signal: watched.signal });
    window.addEventListener("scroll", stale, { signal: watched.signal, passive: true, capture: true });
    const source = moving && host.window(moving);
    cancelDrag = startWindowDrag({
      stage: root.closest<HTMLElement>(".sh-root") ?? document.body,
      ...(source ? { source } : {}),
      label: card ? "" : label?.trim() || target?.kind || "Window",
      copyWidth: host.listWidth,
      aim(x, y) {
        const { area, scroll, tops, rows, insert } = geometry();
        const workspace = rows.find(({ rect }) => x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom);
        if (workspace) { part(); drop = { type: "workspace", id: workspace.id }; return { rect: workspace.rect, label: workspace.label }; }
        const at = previewStrip(frame, x - area.left, y - area.top, scroll, (id) => tops.get(id) ?? 0, moving?.id, insert, card && CARD_EDGE_PX);
        part(at?.part);
        drop = at?.drop;
        // Every place in the row is one the window would fill, so the dragged window docks in its box (window-drag.ts).
        return at && { rect: { ...at.rect, x: area.left + at.rect.x, y: area.top + at.rect.y }, label: words(at.drop, Boolean(moving)), dock: true };
      },
      nudge(x) {
        const g = geometry();
        const { area, scroll: before } = g;
        const speed = x <= area.right && x > area.right - EDGE_PX ? NUDGE_PX : x >= area.left && x < area.left + EDGE_PX ? -NUDGE_PX : 0;
        const next = speed ? Math.max(0, Math.min(frame.overflow, before + speed)) : before;
        if (next === before) return false;
        g.scroll = next;
        root.scrollLeft = next;
        return true;
      },
      end(commit) {
        cancelDrag = undefined;
        watched.abort();
        // The windows fly from where they stepped aside to their new places.
        const rects = reduced.matches ? undefined : flip.measure(track.querySelectorAll<HTMLElement>(".sh-column > .ui-window"));
        part();
        if (commit && drop && card) { if (drop.type === "layout") card(drop.destination); }
        else if (commit && drop) commitDrop(drop, place, moving, target);
        if (rects) flip.play(rects);
      },
    }, first);
  }

  /** Start a title drag only beyond the press slop, leaving ordinary menu clicks intact. */
  function bindTitle(element: HTMLElement, id: string): () => void {
    const owned = new AbortController();
    let press: AbortController | undefined;
    element.addEventListener("pointerdown", (start) => {
      press?.abort();
      suppressClick = false;
      if (start.button !== 0 || start.pointerType === "touch" || host.compact()) return;
      const active = new AbortController();
      press = active;
      /** The press owns listeners only until it becomes a drag or is released. */
      function release(): void { active.abort(); if (press === active) press = undefined; }
      window.addEventListener("pointermove", (event) => {
        if (event.pointerId !== start.pointerId || Math.hypot(event.clientX - start.clientX, event.clientY - start.clientY) < 6) return;
        release();
        const window = host.layout.active().columns.flatMap((column) => column.windows).find((item) => item.id === id);
        if (!window || window.provisional) return;
        suppressClick = true;
        drag(event, window, undefined, element.textContent?.trim());
      }, { signal: active.signal });
      window.addEventListener("pointerup", release, { signal: active.signal });
      window.addEventListener("pointercancel", release, { signal: active.signal });
    }, { signal: owned.signal });
    element.addEventListener("click", (event) => {
      if (!event.detail || !suppressClick) return;
      suppressClick = false;
      event.preventDefault();
      event.stopImmediatePropagation();
    }, { signal: owned.signal, capture: true });
    return () => { owned.abort(); press?.abort(); };
  }

  return {
    root, update, bindTitle,
    reveal(id, smooth = false) {
      const column = frame?.columns.find(({ windows }) => windows.some(({ window }) => window.id === id));
      if (!column) return;
      const behavior = smooth && !reduced.matches ? "smooth" : "instant";
      // A column already whole on screen stays where it is: moving the row to its snap would only push away what is beside it,
      // such as the list the person is choosing from (#830). Half a pixel covers rounding.
      const left = root.scrollLeft;
      const inView = column.rect.x >= left - 0.5 && column.rect.x + column.rect.width <= left + root.clientWidth + 0.5;
      if (!inView) {
        aim = behavior === "smooth" ? column.snap : undefined;
        aimRetried = false;
        root.scrollTo({ left: column.snap, behavior });
        if (aim !== undefined) watchGlide();
      }
      const holder = columns.get(column.id);
      const item = column.windows.find(({ window }) => window.id === id);
      if (!holder || !item) return;
      const top = item.rect.y - column.rect.y;
      const offset = holder.scrollTop;
      if (top < offset) holder.scrollTo({ top, behavior });
      else if (top + item.rect.height > offset + holder.clientHeight) {
        holder.scrollTo({ top: Math.min(top, top + item.rect.height - holder.clientHeight), behavior });
      }
    },
    dragTarget(event, target, label) { drag(event, undefined, target, label); },
    dragCard(event, drop) { drag(event, undefined, undefined, undefined, drop); },
    /**
     * Moves every window from its old place to its new one: one FLIP for every change a pointer makes, Maximise and Restore included
     * (ease-out, 280 ms, interruptible: a new glide measures each window where it is now). Two things make Maximise and Restore read as one
     * motion of one window (owner, 2026-12-06, #691; ported from j1752 151f223a5):
     * - the corners move with it: a maximised window is square, so the radius is animated and no corner pops at either end;
     * - a window going back keeps a screen-fixed box above the sidebar until it lands, because a window in its column is clipped by the
     *   column, which chopped everything outside it on the first frames.
     * Only `transform` and the radius move. Keys do not animate (the caller skips the glide) and reduced motion is instant.
     */
    glide(change) {
      if (reduced.matches || host.compact()) { change(); return; }
      const nodes = [...track.querySelectorAll<HTMLElement>(".sh-column > .ui-window")];
      const rects = flip.measure(nodes);
      // A flight still running ends here, where the window is: it is back in its column before the layout changes.
      flight?.();
      const radius = new Map(nodes.map((node) => [node, getComputedStyle(node).borderTopLeftRadius] as const));
      const was = nodes.find((node) => node.hasAttribute("data-maximised"));
      change();
      const back = was && !was.hasAttribute("data-maximised") && was.isConnected && !was.hidden ? was : undefined;
      if (back) {
        const box = back.getBoundingClientRect();
        const rest = { left: back.style.left, top: back.style.top, width: back.style.width, height: back.style.height };
        back.dataset.flying = "";
        position(back, { x: box.left, y: box.top, width: box.width, height: box.height });
        const end = (): void => {
          if (flight !== end) return;
          flight = undefined;
          delete back.dataset.flying;
          Object.assign(back.style, rest);
        };
        flight = end;
      }
      flip.play(rects, true);
      for (const node of nodes) {
        const from = radius.get(node)!, to = node.isConnected ? getComputedStyle(node).borderTopLeftRadius : from;
        if (from !== to) node.animate([{ borderRadius: from }, { borderRadius: to }], { duration: 280, easing: EASE_OUT });
      }
      if (back) {
        const end = flight;
        const moving = back.getAnimations();
        if (moving.length) void Promise.allSettled(moving.map((animation) => animation.finished)).then(() => { if (flight === end) end?.(); });
        else end?.();
      }
    },
    dispose() {
      events.abort();
      cancelDrag?.();
      if (scrollTimer !== undefined) clearTimeout(scrollTimer);
      observed.disconnect();
      for (const { handle } of handles.values()) handle.dispose();
      root.remove();
    },
  };
}
