// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What a person sees while a window or a sidebar row is dragged: a small live copy under the pointer, one preview surface
 * that glides between the places it could land and says what each does, and the source lifted out of the light. The
 * strip decides where it may land; this file draws it. A move only writes a transform, and nothing runs at rest.
 */
import { raiseDragShield } from "../../../../packages/ui/src/drag-shield";
import type { StripRect } from "./layout-geometry";

/** A place under the pointer, in viewport pixels, and the words for it. */
export interface DragPlace { readonly rect: StripRect; readonly label: string }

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

/**
 * A still picture of a window: no ids, nothing that loads, and what its canvases show now.
 *
 * The picture is shown at `scale` of the window's size, so each canvas copy is drawn at that size too: a copy at full
 * size would upload a texture many times larger than anything the pointer can show, and the first frame of the drag
 * would wait for the compositor to do it (measured in Safari's Timelines: 11 ms of composite at the press, #691).
 * The copy keeps the source's layout size in CSS pixels, so only its pixel count changes.
 */
function copyOf(source: HTMLElement, scale: number): HTMLElement {
  const copy = source.cloneNode(true) as HTMLElement;
  const drawn = source.querySelectorAll("canvas");
  copy.querySelectorAll("canvas").forEach((canvas, index) => {
    const from = drawn[index];
    if (!from?.width || !from.height) return;
    canvas.style.width = `${from.offsetWidth}px`;
    canvas.style.height = `${from.offsetHeight}px`;
    canvas.width = Math.max(1, Math.round(from.width * scale));
    canvas.height = Math.max(1, Math.round(from.height * scale));
    canvas.getContext("2d")?.drawImage(from, 0, 0, canvas.width, canvas.height);
  });
  for (const node of copy.querySelectorAll("iframe, video, object, script")) node.remove();
  for (const node of copy.querySelectorAll("[id]")) node.removeAttribute("id");
  copy.removeAttribute("id");
  copy.removeAttribute("data-maximised");
  copy.style.cssText = `position:relative;width:${source.offsetWidth}px;height:${source.offsetHeight}px`;
  return copy;
}

/** Starts drawing a drag from an event that has already passed the press slop. Returns a function that cancels it. */
export function startWindowDrag(host: WindowDragHost, first: PointerEvent): () => void {
  const zone = document.createElement("div");
  const words = document.createElement("span");
  const ghost = document.createElement("div");
  zone.className = "sh-drop";
  words.className = "sh-drop-label";
  zone.append(words);
  zone.setAttribute("role", "status");
  ghost.className = "sh-ghost";
  ghost.setAttribute("aria-hidden", "true");
  ghost.inert = true;
  const { source } = host;
  if (source) {
    ghost.classList.add("sh-ghost-window");
    const scale = Math.min(1, host.copyWidth() / Math.max(1, source.offsetWidth));
    ghost.style.setProperty("--sh-ghost-scale", String(scale));
    ghost.append(copyOf(source, scale));
    source.dataset.lifted = "";
  } else {
    ghost.classList.add("ui-pill");
    ghost.textContent = host.label;
    // A thing that moves by itself has the pointer already, so it needs no name.
    ghost.hidden = !host.label;
  }
  const lower = raiseDragShield("grabbing", host.stage);
  host.stage.append(zone, ghost);
  document.documentElement.dataset.shellDragging = "";
  const events = new AbortController();
  let point = { x: first.clientX, y: first.clientY };
  let scheduled = 0;
  let over = false;
  let drawnZone = "";

  /** Moves the copy and the preview to the last point, and keeps the strip scrolling while the point is at its edge. */
  function paint(): void {
    scheduled = 0;
    // The strip measures before anything is written, so a frame never lays the page out twice.
    const moved = host.nudge(point.x);
    const place = host.aim(point.x, point.y);
    over = Boolean(place);
    ghost.style.translate = `${point.x}px ${point.y}px`;
    const next = place ? [place.rect.x, place.rect.y, place.rect.width, place.rect.height, place.label].join() : "";
    if (next === drawnZone) {
      // The place under the pointer is the same one: nothing to draw.
    } else if (place) {
      // The surface appears in place; it only glides from one place to the next.
      const appears = zone.dataset.on === undefined;
      zone.style.transitionProperty = appears ? "opacity" : "";
      zone.style.translate = `${place.rect.x}px ${place.rect.y}px`;
      zone.style.width = `${place.rect.width}px`;
      zone.style.height = `${place.rect.height}px`;
      zone.dataset.on = "";
      if (words.textContent !== place.label) words.textContent = place.label;
    } else {
      delete zone.dataset.on;
      words.textContent = "";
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
