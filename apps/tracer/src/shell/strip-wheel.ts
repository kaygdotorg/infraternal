// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The row of windows takes a sideways wheel or trackpad swipe from anywhere in the shell. Left to the browser, a window
 * that could scroll a few pixels kept the whole swipe. The row follows the delta, momentum included, and settles on a
 * column when the events stop. A box that can still scroll sideways keeps its own gesture. Option and the wheel steps a
 * column at a time (D377).
 */

/** The row and where it can rest. */
export interface StripWheelHost {
  /** Events over this element move the row. */
  readonly stage: HTMLElement;
  readonly row: HTMLElement;
  /** The scroll positions at which a column is at the row's start, in order. Empty when there is nothing to scroll. */
  rests(): readonly number[];
  reduced(): boolean;
  /** The row rests where it is, so the position may be saved. */
  settled(): void;
  readonly signal: AbortSignal;
}

/** How long after the last wheel event the row settles, in milliseconds. */
const SETTLE_MS = 140;
/** How far past a column's start the row may sit and still keep that column, in pixels. */
const KEEP_PX = 24;
/** The wheel travel that makes one column step, in pixels. */
const STEP_PX = 40;

/** Binds the wheel. The answer says whether a gesture is running, so a scroll's end is not taken for a rest. */
export function bindStripWheel(host: StripWheelHost): () => boolean {
  const { row, stage } = host;
  let timer = 0;
  let heading = 0;
  let travel = 0;

  /** True when something between the target and the row can still scroll this way. */
  function keeps(target: Element, direction: number): boolean {
    for (let box: Element | null = target; box && box !== row && box !== stage; box = box.parentElement) {
      if (box.scrollWidth <= box.clientWidth + 1 || !/auto|scroll/.test(getComputedStyle(box).overflowX)) continue;
      if (direction > 0 ? box.scrollLeft + box.clientWidth < box.scrollWidth - 1 : box.scrollLeft > 0) return true;
    }
    return false;
  }
  /** Goes to a rest. */
  function go(left: number): void { row.scrollTo({ left, behavior: host.reduced() ? "instant" : "smooth" }); }
  /** Settles on the next column the gesture headed for. */
  function settle(): void {
    timer = 0;
    const at = row.scrollLeft;
    const all = host.rests();
    const to = heading > 0 ? all.find((x) => x >= at - KEEP_PX) ?? all.at(-1) : [...all].reverse().find((x) => x <= at + KEEP_PX) ?? all[0];
    if (to === undefined) return;
    if (Math.abs(to - at) > 0.5) go(to); else host.settled();
  }
  stage.addEventListener("wheel", (event) => {
    const { target } = event;
    const all = host.rests();
    if (all.length < 2 || event.ctrlKey || !(target instanceof Element) || target.closest("[data-input-lock]")) return;
    if (event.altKey) {
      if (target.closest("[data-keyboard-capture]")) return;
      event.preventDefault();
      travel += event.deltaY || event.deltaX;
      if (Math.abs(travel) < STEP_PX) return;
      const forward = travel > 0;
      travel = 0;
      const next = forward ? all.find((x) => x > row.scrollLeft + 2) : [...all].reverse().find((x) => x < row.scrollLeft - 2);
      if (next !== undefined) go(next);
      return;
    }
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? row.clientWidth : 1;
    // Shift turns a plain wheel sideways; some systems have already done so in the event.
    const turned = event.shiftKey && !event.deltaX;
    const across = (turned ? event.deltaY : event.deltaX) * unit;
    const down = (turned ? 0 : event.deltaY) * unit;
    if (Math.abs(across) <= Math.abs(down) || keeps(target, Math.sign(across))) return;
    event.preventDefault();
    heading = Math.sign(across);
    // An instant step also ends a glide that is still running.
    row.scrollTo({ left: row.scrollLeft + across, behavior: "instant" });
    window.clearTimeout(timer);
    timer = window.setTimeout(settle, SETTLE_MS);
  }, { passive: false, capture: true, signal: host.signal });
  host.signal.addEventListener("abort", () => window.clearTimeout(timer), { once: true });
  return () => timer !== 0;
}
