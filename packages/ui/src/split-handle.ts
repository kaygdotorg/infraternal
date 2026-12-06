// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The split handle: the one draggable divider between two things that share a width or a height (the sidebar and the
 * workspace, two columns of windows, two windows of a stack). It owns the gesture, the keys and the accessibility; the
 * caller owns the geometry and says what a new value means.
 *
 * - Pointer, pen and touch: the handle follows 1:1. The value is computed from the total travel since the press, never
 *   from the last move, so a dropped frame cannot drift. At most one `change` per animation frame.
 * - Keyboard: the arrows of the handle's axis step it (Shift steps further), Home restores the default. A key never
 *   animates and holding it steps once per repeat.
 * - Double click restores the default.
 * - During a drag nothing is measured: the limits and snap points are read once, at the press, and the accessible
 *   attributes are written at the end (reading them after each `change` forced a layout per frame).
 * - Soft snaps: while a pointer drags, a value close to one of `snaps()` lands on it. Keys do not snap.
 *
 * Two looks, chosen by the caller: `faded` is always drawn as a short quiet bar (the sidebar's edge), `hover` is only
 * drawn while the pointer is on it, it has focus or it is dragged (dividers between windows).
 */

import { raiseDragShield } from "./drag-shield";

/** Geometry the handle reads from its owner; every number is in the same unit (CSS pixels). */
export interface SplitHandleOptions {
  /** `x`: a vertical line that moves left and right. `y`: a horizontal line that moves up and down. */
  axis: "x" | "y";
  /** The accessible name ("Sidebar width"). */
  label: string;
  /** `faded` is always visible; `hover` (default) appears on hover, focus and drag. */
  variant?: "faded" | "hover";
  /** The current value (the size before the handle). */
  value(): number;
  min(): number;
  max(): number;
  /** Runs when a drag or a key step starts, before the first `change`. */
  begin?(): void;
  /** The value the owner should apply, already clamped (and snapped for a pointer). */
  change(next: number, source: "pointer" | "keyboard"): void;
  /** Runs once when a drag ends. */
  end?(): void;
  /** Restores the default size (Home and double click). */
  reset(): void;
  /** Values a pointer drag lands on when it is within `snapRadius` of them. */
  snaps?(): readonly number[];
  /** How near a snap point a pointer must be to land on it, in CSS pixels. */
  snapRadius?(): number;
  /** Pixels per arrow key. Default 16. */
  step?: number;
}

/** The handle's element and the calls its owner needs. */
export interface SplitHandle {
  readonly root: HTMLElement;
  /** Re-reads the value and limits into the accessible attributes (after the owner changes them). */
  sync(): void;
  dispose(): void;
}

/** Builds a divider; the caller places `root` (absolutely, on the shared edge) and sizes its length. */
export function createSplitHandle(options: SplitHandleOptions): SplitHandle {
  const root = document.createElement("div");
  root.className = "ui-split";
  root.dataset.axis = options.axis;
  root.dataset.variant = options.variant ?? "hover";
  root.tabIndex = 0;
  root.setAttribute("role", "separator");
  root.setAttribute("aria-label", options.label);
  // A separator is named by the direction of its line, not of its travel.
  root.setAttribute("aria-orientation", options.axis === "x" ? "vertical" : "horizontal");
  const mark = document.createElement("span");
  mark.className = "ui-split-mark";
  mark.setAttribute("aria-hidden", "true");
  root.append(mark);

  const clamp = (value: number): number => Math.min(options.max(), Math.max(options.min(), value));
  const sync = (): void => {
    root.setAttribute("aria-valuemin", String(Math.round(options.min())));
    root.setAttribute("aria-valuemax", String(Math.round(options.max())));
    root.setAttribute("aria-valuenow", String(Math.round(options.value())));
  };

  const events = new AbortController();
  const { signal } = events;
  let drag: { id: number; origin: number; start: number; next: number; applied: number; frame: number; min: number; max: number; snaps: readonly number[]; radius: number; lower(): void } | undefined;

  const apply = (): void => {
    if (!drag) return;
    drag.frame = 0;
    if (drag.next === drag.applied) return;
    drag.applied = drag.next;
    options.change(drag.next, "pointer");
  };
  const finish = (event: PointerEvent): void => {
    if (!drag || event.pointerId !== drag.id) return;
    if (drag.frame) { cancelAnimationFrame(drag.frame); apply(); }
    drag.lower();
    drag = undefined;
    root.removeAttribute("data-dragging");
    options.end?.();
    sync();
  };

  root.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || drag) return;
    event.preventDefault();
    options.begin?.();
    const origin = options.axis === "x" ? event.clientX : event.clientY;
    const start = options.value();
    drag = {
      id: event.pointerId, origin, start, next: start, applied: start, frame: 0, min: options.min(), max: options.max(), snaps: options.snaps?.() ?? [], radius: options.snapRadius?.() ?? 0,
      // The cursor stays the resize cursor wherever the pointer goes, and nothing under it hovers.
      lower: raiseDragShield(options.axis === "x" ? "col-resize" : "row-resize"),
    };
    root.setAttribute("data-dragging", "");
    root.setPointerCapture(event.pointerId);
  }, { signal });
  root.addEventListener("pointermove", (event) => {
    if (!drag || event.pointerId !== drag.id) return;
    const within = (value: number): number => Math.min(drag!.max, Math.max(drag!.min, value));
    let next = within(drag.start + (options.axis === "x" ? event.clientX : event.clientY) - drag.origin);
    for (const snap of drag.snaps) if (Math.abs(next - snap) <= drag.radius) { next = within(snap); break; }
    drag.next = next;
    if (!drag.frame) drag.frame = requestAnimationFrame(apply);
  }, { signal });
  root.addEventListener("pointerup", finish, { signal });
  root.addEventListener("pointercancel", finish, { signal });
  root.addEventListener("dblclick", (event) => { event.preventDefault(); options.reset(); sync(); }, { signal });
  root.addEventListener("keydown", (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const back = options.axis === "x" ? "ArrowLeft" : "ArrowUp";
    const on = options.axis === "x" ? "ArrowRight" : "ArrowDown";
    if (event.key === "Home") { event.preventDefault(); event.stopPropagation(); options.reset(); sync(); return; }
    if (event.key !== back && event.key !== on) return;
    event.preventDefault();
    event.stopPropagation();
    const step = (options.step ?? 16) * (event.shiftKey ? 4 : 1);
    options.begin?.();
    options.change(clamp(options.value() + (event.key === on ? step : -step)), "keyboard");
    options.end?.();
    sync();
  }, { signal });
  root.addEventListener("focus", sync, { signal });
  sync();

  return { root, sync, dispose() { if (drag) { cancelAnimationFrame(drag.frame); drag.lower(); drag = undefined; } events.abort(); root.remove(); } };
}
