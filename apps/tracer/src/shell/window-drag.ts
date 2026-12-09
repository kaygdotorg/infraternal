// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a person sees while a window or a sidebar row is dragged: one light snapshot of the window (packages/ui window-snapshot.ts), the one
 * drop box that glides between the places it could land and says what each does, and the source lifted out of the light. The strip decides
 * where it may land; this file draws it.
 *
 * Over a place the window would fill, the box is opaque and the snapshot sits in it, scaled by one factor and anchored at its top left, so
 * the box shows the window as it will look there: its pill, its action pill and the last picture of its content (owner, 2026-12-06: "I don't
 * see a window control icon where it says New Column here"). Elsewhere the snapshot follows the pointer, small. The words are a layer of
 * their own above it. A move writes only `translate` and `scale` on the snapshot, and nothing runs at rest.
 * Ported from j1752 8659607986, e95464634d, 797970f365 and 13c48a52e2 (#691).
 */
import { raiseDragShield } from "../../../../packages/ui/src/drag-shield";
import { settleSnapshot, snapshotWindow } from "../../../../packages/ui/src/window-snapshot";
import type { StripRect } from "./layout-geometry";

/** How far the small snapshot sits from the pointer, in pixels, so the pointer never covers its pill. */
const POINTER_GAP = 12;
/** The width of the drop box's outline, in pixels: a docked snapshot sits inside it. */
const OUTLINE = 2;

/**
 * A place under the pointer, in viewport pixels, and the words for it. `dock` marks a place the window would fill (a column, a side of a
 * window, the whole area); a workspace row of the sidebar is only a target, so the snapshot stays small under the pointer there.
 */
export interface DragPlace { readonly rect: StripRect; readonly label: string; readonly dock?: boolean }

/** What the strip supplies for one drag. */
export interface WindowDragHost {
  /** The shell's root: the copy and the preview take its styles. */
  readonly stage: HTMLElement;
  /** The window being moved. Without one, the drag carries a name. */
  readonly source?: HTMLElement;
  /** The name under the pointer. Empty for a thing that moves by itself, like the Quick Terminal's card. */
  readonly label: string;
  /** The width the copy is drawn at, in pixels, when the window is wider. */
  copyWidth(): number;
  /** Finds the place under the pointer. Called once for each frame that has a new point. */
  aim(x: number, y: number): DragPlace | undefined;
  /** Scrolls the strip while the pointer rests near its edge. Returns whether it moved. */
  nudge(x: number): boolean;
  /** The drag ended. `drop` says whether it ended on the last place. Runs before the preview goes, so it can measure. */
  end(drop: boolean): void;
}

/** Starts drawing a drag from an event that has already passed the press slop. Returns a function that cancels it. */
export function startWindowDrag(host: WindowDragHost, first: PointerEvent): () => void {
  const zone = document.createElement("div");
  const words = document.createElement("span");
  const ghost = document.createElement("div");
  zone.className = "sh-drop";
  words.className = "sh-drop-label";
  // The box is the live region and says the words to a screen reader; the words on screen are a layer of their own above the snapshot.
  const said = document.createElement("span");
  said.className = "visually-hidden";
  zone.append(said);
  zone.setAttribute("role", "status");
  words.setAttribute("aria-hidden", "true");
  ghost.className = "sh-ghost";
  ghost.setAttribute("aria-hidden", "true");
  ghost.inert = true;
  const { source } = host;
  /** The size of the window the snapshot was taken of, or nothing for a drag that carries a name. */
  let carried: { width: number; height: number } | undefined;
  /** The scale of the small snapshot that follows the pointer. */
  let small = 1;
  if (source) {
    ghost.classList.add("sh-ghost-window");
    carried = { width: Math.max(1, source.offsetWidth), height: Math.max(1, source.offsetHeight) };
    small = Math.min(1, host.copyWidth() / carried.width);
    ghost.append(snapshotWindow(source, small));
    source.dataset.lifted = "";
  } else {
    ghost.classList.add("ui-pill");
    ghost.textContent = host.label;
    // A thing that moves by itself has the pointer already, so it needs no name.
    ghost.hidden = !host.label;
  }
  const lower = raiseDragShield("grabbing", host.stage);
  host.stage.append(zone, ghost, words);
  if (source) settleSnapshot(ghost.firstElementChild as HTMLElement);
  document.documentElement.dataset.shellDragging = "";
  const events = new AbortController();
  let point = { x: first.clientX, y: first.clientY };
  let scheduled = 0;
  let over = false;
  let drawnZone = "";

  /** Puts the one carried layer where it belongs: docked in the box at one uniform scale, or small beside the pointer. `translate` and `scale` only. */
  function placeGhost(place: DragPlace | undefined): void {
    if (!carried) { ghost.style.translate = `${point.x}px ${point.y}px`; return; }
    if (place?.dock) {
      const fit = Math.min(1, (place.rect.width - OUTLINE * 2) / carried.width, (place.rect.height - OUTLINE * 2) / carried.height);
      ghost.dataset.docked = "";
      ghost.style.translate = `${place.rect.x + OUTLINE}px ${place.rect.y + OUTLINE}px`;
      ghost.style.scale = String(Math.max(0.01, fit));
      return;
    }
    delete ghost.dataset.docked;
    ghost.style.translate = `${point.x + POINTER_GAP}px ${point.y + POINTER_GAP}px`;
    ghost.style.scale = String(small);
  }

  /** Moves the snapshot and the box to the last point, and keeps the strip scrolling while the point is at its edge. */
  function paint(): void {
    scheduled = 0;
    // The strip measures before anything is written, so a frame never lays the page out twice.
    const moved = host.nudge(point.x);
    const place = host.aim(point.x, point.y);
    over = Boolean(place);
    placeGhost(place);
    const next = place ? [place.rect.x, place.rect.y, place.rect.width, place.rect.height, place.label, place.dock].join() : "";
    if (next === drawnZone) {
      // The place under the pointer is the same one: nothing to draw.
    } else if (place) {
      // The box appears in place; it only glides from one place to the next.
      const appears = zone.dataset.on === undefined;
      zone.style.transitionProperty = appears ? "opacity" : "";
      words.style.transitionProperty = appears ? "opacity" : "";
      zone.style.translate = `${place.rect.x}px ${place.rect.y}px`;
      zone.style.width = `${place.rect.width}px`;
      zone.style.height = `${place.rect.height}px`;
      // A window going into a place is drawn over an opaque box; a row of the sidebar keeps its own look under the outline.
      zone.toggleAttribute("data-solid", Boolean(carried && place.dock));
      words.style.translate = `${place.rect.x + place.rect.width / 2}px ${place.rect.y + place.rect.height / 2}px`;
      zone.dataset.on = "";
      words.dataset.on = "";
      if (words.textContent !== place.label) words.textContent = said.textContent = place.label;
    } else {
      delete zone.dataset.on;
      delete words.dataset.on;
      words.textContent = said.textContent = "";
    }
    drawnZone = next;
    if (moved) scheduled = requestAnimationFrame(paint);
  }
  /** Input can arrive faster than the display: only the latest point is painted. */
  function move(event: PointerEvent): void {
    if (event.pointerId !== first.pointerId) return;
    event.preventDefault();
    point = { x: event.clientX, y: event.clientY };
    if (!scheduled) scheduled = requestAnimationFrame(paint);
  }
  /** Ends the drag on every path and gives the controls back. */
  function stop(drop: boolean): void {
    if (events.signal.aborted) return;
    events.abort();
    if (scheduled) cancelAnimationFrame(scheduled);
    if (source) delete source.dataset.lifted;
    host.end(drop && over);
    lower();
    zone.remove();
    ghost.remove();
    words.remove();
    delete document.documentElement.dataset.shellDragging;
  }
  const options = { signal: events.signal, capture: true };
  window.addEventListener("pointermove", move, options);
  window.addEventListener("pointerup", (event) => {
    if (event.pointerId !== first.pointerId) return;
    point = { x: event.clientX, y: event.clientY };
    if (scheduled) cancelAnimationFrame(scheduled);
    paint();
    stop(true);
  }, options);
  window.addEventListener("pointercancel", () => stop(false), options);
  window.addEventListener("blur", () => stop(false), options);
  window.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    event.preventDefault();
    event.stopImmediatePropagation();
    stop(false);
  }, options);
  move(first);
  return () => stop(false);
}
