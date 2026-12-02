/** Draws desktop window columns and compact pages using the same stable frame elements. */
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { createSplitHandle, type SplitHandle } from "../../../../packages/ui/src/split-handle";
import { createFlip } from "../canvas/layout/flip";
import { samePlace, type LayoutOperation, type ShellArrangement, type ShellDivider, type ShellLayout, type ShellPlace, type ShellTarget, type ShellWindow } from "./layout";
import { nearestColumn, previewStrip, projectStrip, stepColumn, type StripDrop, type StripFrame, type StripRect, type StripResize } from "./layout-geometry";

/** The composition root supplies its real frames and workspace targets. */
export interface StripHost {
  readonly layout: ShellLayout;
  compact(): boolean;
  window(item: ShellWindow): HTMLElement | undefined;
  gap(): number;
  inset(): number;
  minWidth(item: ShellWindow): number;
  minHeight(): number;
  workspaceAt?(clientX: number, clientY: number): { id: string; rect: DOMRect } | undefined;
  addToWorkspace?(target: ShellTarget, id: string): void;
  refuse?(message: string): void;
}

/** One strip mount can be updated in place until the signed-in shell ends. */
export interface ShellStrip {
  readonly root: HTMLElement;
  update(): void;
  reveal(id: string, smooth?: boolean): void;
  bindTitle(element: HTMLElement, id: string): () => void;
  dragTarget(event: PointerEvent, target: ShellTarget, label?: string): void;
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
        snaps: () => [read().total / 2],
        snapRadius: () => 8,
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

  /** Says which edges have more columns beyond them, so the row fades there and nowhere else. */
  function fade(): void {
    const area = root.parentElement;
    if (!area) return;
    const value = host.compact() || !frame || frame.covering ? "" : [root.scrollLeft > 1 ? "left" : "", root.scrollLeft < frame.overflow - 1 ? "right" : ""].filter(Boolean).join(" ");
    if (value) area.dataset.fade = value; else delete area.dataset.fade;
  }
  root.addEventListener("scroll", fade, { signal, passive: true });

  /** Place frames without rebuilding their bodies when they become hidden or move to another stack. */
  function update(): void {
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
    const gap = host.gap();
    const minHeight = host.minHeight();
    const minimums = new Map<string, number>();
    for (const column of layout.columns) for (const item of column.windows) minimums.set(item.id, host.minWidth(item));
    const minWidth = (item: ShellWindow): number => minimums.get(item.id) ?? 0;
    frame = projectStrip(layout, {
      width: root.clientWidth, height: root.clientHeight, gap, inset: host.inset(),
      minHeight, compact: host.compact(), minWidth,
    }, sizing?.resize);
    const previousCover = !covering.hidden;
    covering.hidden = !frame.covering;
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
      element.toggleAttribute("data-first", index === 0);
      const box = frame.columns[index];
      element.hidden = !box;
      if (box) position(element, box.rect);
      for (const [row, window] of column.windows.entries()) {
        const node = host.window(window);
        if (!node) continue;
        if (frame.covering?.window.id === window.id) {
          position(covering, frame.covering.rect);
          parent(node, covering);
          position(node, frame.covering.rect);
        } else {
          parent(node, element);
          const item = box?.windows[row];
          if (item && box) position(node, { ...item.rect, x: 0, y: item.rect.y - box.rect.y });
        }
      }
      if (!box || column.windows.some(({ provisional }) => provisional)) continue;
      const next = frame.columns[index + 1];
      const pair = next && frame.overflow < 1;
      const minimum = Math.max(...column.windows.map(minWidth));
      const nextColumn = layout.columns[index + 1];
      if (next || frame.overflow >= 1) divider(`col:${column.id}${pair ? `:${next.id}` : ""}`, {
        divider: pair ? { type: "columns", first: column.id, second: next.id } : { type: "column", first: column.id },
        axis: "x", parent: track, x: box.rect.x + box.rect.width + gap / 2, y: box.rect.y, length: box.rect.height,
        value: box.rect.width, total: pair ? box.rect.width + next.rect.width : frame.inner.width,
        weight: pair ? column.width + nextColumn!.width : 1, minimum,
        nextMinimum: pair ? Math.max(...nextColumn!.windows.map(minWidth)) : 0,
      }, usedHandles);
      for (let row = 0; row + 1 < box.windows.length; row++) {
        const top = box.windows[row]!;
        const bottom = box.windows[row + 1]!;
        divider(`row:${top.window.id}:${bottom.window.id}`, {
          divider: { type: "stack", first: top.window.id, second: bottom.window.id },
          axis: "y", parent: element, x: 0, y: top.rect.y - box.rect.y + top.rect.height + gap / 2, length: box.rect.width,
          value: top.rect.height, total: top.rect.height + bottom.rect.height, weight: top.window.share + bottom.window.share,
          minimum: minHeight, nextMinimum: minHeight,
        }, usedHandles);
      }
    }
    for (const [id, element] of columns) if (!usedColumns.has(id)) { element.remove(); columns.delete(id); }
    for (const [key, drawn] of handles) if (!usedHandles.has(key)) { drawn.handle.dispose(); handles.delete(key); }
    if (!frame.covering && (placeChanged || previousCover || root.scrollLeft > frame.overflow)) root.scrollLeft = frame.scroll;
    fade();
    if (animate) flip.play(animate, true, { visualDuration: 0.2 });
  }

  /** Move to the nearest distinct stop. Native horizontal tracks keep their own wheel. */
  function wheel(event: WheelEvent): void {
    if (!frame?.overflow || (!event.shiftKey && !event.altKey) || !event.deltaY) return;
    if (event.target instanceof Element && event.target.closest("[data-keyboard-capture], [data-input-lock]")) return;
    const column = stepColumn(frame, root.scrollLeft, event.deltaY > 0);
    if (!column) return;
    event.preventDefault();
    root.scrollTo({ left: column.snap, behavior: reduced.matches ? "instant" : "smooth" });
  }

  /** Saving scroll once at a snap avoids a write or render for every native scroll event. */
  function settled(): void {
    if (!frame?.overflow || sizing || cancelDrag) return;
    const column = nearestColumn(frame, root.scrollLeft);
    if (!column) return;
    if (Math.abs(root.scrollLeft - column.snap) > 1) {
      root.scrollTo({ left: column.snap, behavior: reduced.matches ? "instant" : "smooth" });
      return;
    }
    apply({ type: "scroll", id: column.id });
  }
  root.addEventListener("wheel", wheel, { signal, passive: false });
  if (Reflect.has(root, "onscrollend")) root.addEventListener("scrollend", settled, { signal });
  else root.addEventListener("scroll", () => {
    if (scrollTimer !== undefined) clearTimeout(scrollTimer);
    scrollTimer = setTimeout(settled, 100);
  }, { signal, passive: true });
  const observed = new ResizeObserver(update);
  observed.observe(root);

  /** Perform a real drop after confirming it still has a usable destination. */
  function commitDrop(drop: StripDrop, place: ShellPlace, window?: ShellWindow, target?: ShellTarget): void {
    const item = window?.target ?? target;
    if (!item) return;
    if (drop.type === "workspace") { host.addToWorkspace?.(item, drop.id); return; }
    if (drop.type === "maximise") { if (window) apply({ type: "maximise", id: window.id }, place); return; }
    const rects = flip.measure(track.querySelectorAll<HTMLElement>(".sh-column > .ui-window"));
    const column = crypto.randomUUID();
    const changed = window ? apply({ type: "move", id: window.id, column, to: drop.destination }, place)
      : apply({ type: "insert", id: crypto.randomUUID(), target: item, column, to: drop.destination }, place);
    if (changed) { update(); flip.play(rects); }
    else host.refuse?.("This window cannot move there.");
  }

  /** Start a pointer-owned drag. The guard keeps all unrelated controls quiet until release. */
  function drag(first: PointerEvent, moving?: ShellWindow, target?: ShellTarget, label?: string): void {
    if (cancelDrag || host.compact() || !root.isConnected || !frame) return;
    const place = host.layout.current().current;
    let bounds = root.getBoundingClientRect();
    const guard = document.createElement("div");
    const preview = document.createElement("div");
    const ghost = document.createElement("div");
    guard.className = "sh-window-drag-guard";
    preview.className = "sh-window-preview";
    ghost.className = "ui-pill sh-window-ghost";
    ghost.textContent = label?.trim() || moving?.target.kind || target?.kind || "Window";
    guard.setAttribute("aria-hidden", "true");
    preview.setAttribute("aria-hidden", "true");
    ghost.setAttribute("aria-hidden", "true");
    document.body.append(guard, preview, ghost);
    document.documentElement.dataset.shellDragging = "";
    const dragEvents = new AbortController();
    let drop: StripDrop | undefined;
    let last: StripRect | undefined;
    let motion: Animation | undefined;
    let pending: PointerEvent | undefined;
    let scheduled = 0;
    /** Hide or reposition the one preview surface as the pointer passes valid slots. */
    function paintDrag(event: PointerEvent): void {
      const { clientX, clientY } = event;
      const workspace = host.workspaceAt?.(clientX, clientY);
      const at = workspace ? undefined : previewStrip(frame, clientX - bounds.left, clientY - bounds.top, root.scrollLeft,
        (id) => columns.get(id)?.scrollTop ?? 0, moving?.id);
      drop = workspace ? { type: "workspace", id: workspace.id } : at?.drop;
      const rect = workspace?.rect ?? (at ? { ...at.rect, x: bounds.left + at.rect.x, y: bounds.top + at.rect.y } : undefined);
      preview.hidden = !rect;
      ghost.style.transform = `translate3d(${clientX + 12}px,${clientY + 12}px,0)`;
      if (!rect) { last = undefined; return; }
      if (last && last.x === rect.x && last.y === rect.y && last.width === rect.width && last.height === rect.height) return;
      position(preview, rect);
      motion?.cancel();
      if (last && !reduced.matches) motion = preview.animate([
        { transformOrigin: "top left", transform: `translate(${last.x - rect.x}px,${last.y - rect.y}px) scale(${last.width / Math.max(1, rect.width)},${last.height / Math.max(1, rect.height)})` },
        { transformOrigin: "top left", transform: "none" },
      ], { duration: 150, easing: EASE_OUT });
      last = rect;
    }
    /** Input can arrive faster than the display. Only the latest point wakes a paint. */
    function move(event: PointerEvent): void {
      if (event.pointerId !== first.pointerId) return;
      event.preventDefault();
      pending = event;
      if (scheduled) return;
      scheduled = requestAnimationFrame(() => {
        scheduled = 0;
        const point = pending;
        pending = undefined;
        if (point) paintDrag(point);
      });
    }
    /** Release pointer capture and restore the controls on every final path. */
    function stop(): void {
      cancelDrag = undefined;
      dragEvents.abort();
      if (scheduled) cancelAnimationFrame(scheduled);
      motion?.cancel();
      guard.remove();
      preview.remove();
      ghost.remove();
      delete document.documentElement.dataset.shellDragging;
    }
    cancelDrag = stop;
    const opts = { signal: dragEvents.signal, capture: true };
    window.addEventListener("pointermove", move, opts);
    window.addEventListener("pointerup", (event) => {
      if (event.pointerId !== first.pointerId) return;
      paintDrag(event);
      stop();
      if (drop) commitDrop(drop, place, moving, target);
    }, opts);
    window.addEventListener("pointercancel", stop, opts);
    window.addEventListener("blur", stop, opts);
    window.addEventListener("resize", () => { bounds = root.getBoundingClientRect(); }, opts);
    window.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      stop();
    }, opts);
    move(first);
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
      root.scrollTo({ left: column.snap, behavior });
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
