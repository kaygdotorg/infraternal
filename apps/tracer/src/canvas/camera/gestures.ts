/**
 * Gestures on the canvas: wheel, trackpad, touch and pointer, and what each does in each mode (D118, D159, D177, D377).
 *
 * Canvas lock on (snapped):
 * - a wheel or trackpad gesture over a window belongs to that window, including when it reaches an edge or has no scroll
 *   range; it never moves the canvas. A gesture over the empty canvas moves between windows. Option/Alt+wheel only moves
 *   the canvas from the empty background (D118 amendment, 2026-11-29; it no longer overrides content or a window);
 * - touch: one finger only ever scrolls the content under it, never the canvas; two fingers move between windows: a horizontal drag
 *   follows the fingers and springs to the nearest column (a flick may pass two), a vertical drag steps to the
 *   window above or below in the column under them;
 * - a tap on a neighbour peeking in at the edge moves there.
 * Canvas lock off (free): wheel and drag over empty canvas pan, pinch and ctrl-wheel zoom, around the pointer; a tap on a view's
 * region flies in when zoomed out. The input lock freezes all of it.
 *
 * Scroll routing (see `routeWheel`, D118 as amended by D374 and D377): every wheel event over a window belongs to that
 * window, even when the window cannot scroll. Elsewhere, scrollable content owns the whole gesture; only a gesture over the
 * empty canvas moves it. Everything goes through `camera.drive` so the springs always agree with what the fingers did.
 */
import { columnEls, columnRect, stepWindow } from "../layout/columns";
import type { Ctx, ViewRec } from "../context";
import type { Pt } from "../layout/geometry";
import { clamp } from "./camera";
import { canvasDeltas, canvasModifierHeld } from "./canvas-wheel-modifier";
import { onDemand } from "../../on-demand";
import { setActivity } from "../../perf-activity";

/**
 * Installs every canvas gesture on `cx`: the snapped and free wheel, the two-finger touch drag and the taps on a peeking
 * neighbour. It routes each wheel gesture to the content under the pointer or to the empty canvas (D118, D275, D374, D377). It lives as long
 * as `cx.signal`; aborting that removes every listener.
 */
export function installGestures(cx: Ctx): void {
  const { viewport, signal, camera, state, views } = cx;
  const cam = camera.cam;
  // ---- snapped gestures: a wheel or trackpad gesture moves one column or window (a long flick, two) ------
  /**
   * The column a vertical swipe steps: the one under the pointer. Columns take no pointer events (their windows do), so a
   * wheel over the 12 px gap between two stacked windows, or a window that moved under the pointer mid-step, lands on the
   * canvas and `closest` finds nothing: that swipe used to be lost (TASTE: every swipe moves). The column's box is found
   * from its geometry instead.
   */
  const columnAt = (target: Element | null, x: number): HTMLElement | undefined =>
    target?.closest<HTMLElement>(".cl-col") ?? columnEls(views.get(state.currentView)!.colsEl).find((col) => { const r = columnRect(col); return x >= r.left && x <= r.right; });
  const wheelG = { t: 0, x: 0, y: 0, fired: 0, axis: "", m: 0, fell: false, s: 0 };
  const snapWheel = (e: WheelEvent): void => {
    e.preventDefault();
    if (e.ctrlKey || e.metaKey) return; // no zoom while snapped
    const now = performance.now();
    const { dx, dy } = canvasDeltas(e);
    // A new swipe can start inside the previous one's momentum tail, so idleness alone cannot end a gesture: the
    // tail only ever decays, so a clear rise after a fall (or a flip of direction) is a finger on the pad again.
    const m = Math.hypot(dx, dy), sign = Math.sign(dx || dy);
    const fresh = wheelG.fell && m - wheelG.m >= 4 && m > wheelG.m * 1.5 || !!wheelG.s && !!sign && sign !== wheelG.s;
    if (now - wheelG.t > 140 || fresh) { wheelG.x = 0; wheelG.y = 0; wheelG.fired = 0; wheelG.axis = ""; wheelG.fell = false; }
    if (m < wheelG.m * 0.9) wheelG.fell = true;
    wheelG.m = m; wheelG.s = sign || wheelG.s;
    wheelG.t = now;
    wheelG.x += dx; wheelG.y += dy;
    if (!wheelG.axis && Math.hypot(wheelG.x, wheelG.y) > 24) wheelG.axis = Math.abs(wheelG.x) > Math.abs(wheelG.y) ? "x" : "y";
    if (!wheelG.axis) return;
    const total = wheelG.axis === "x" ? wheelG.x : wheelG.y;
    const due = wheelG.fired === 0 ? Math.abs(total) >= 24 : wheelG.fired === 1 && Math.abs(total) >= 900;
    if (!due) return;
    wheelG.fired++;
    const dir = Math.sign(total);
    if (wheelG.axis === "x") {
      const c = views.get(state.currentView);
      if (c) {
        // Within the current view only: `goStop` clamps, so past the first or last window the camera re-aims at the stop it is
        // on, which does not move. (It used to be nudged 36 px past the end and fly back; that elastic bump is the overshoot
        // the owner asked to remove, TASTE section 3.) It never crosses into another view (that is the pill swipe, the number
        // keys, the switcher and the sidebar).
        // Only a step that reaches another stop is a navigation (#775): at the first or last window the camera does not move.
        const to = state.snapIdx + dir;
        if (to >= 0 && to < cx.nav.stopsFor(c).lefts.length) cx.nav.begin();
        cx.nav.goStop(c, to);
      }
    } else {
      const colEl = columnAt(e.target as Element, e.clientX);
      if (colEl) stepWindow(colEl, dir);
    }
  };
  /**
   * Touch: one finger always scrolls the terminal it is on. Two fingers move between windows: a
   * horizontal drag follows the fingers and springs to the nearest column (a flick may pass two), a
   * vertical drag steps to the window above or below in the column under them.
   */
  let two: { x: number; y: number; cx0: number; idx0: number; axis: "" | "x" | "y"; stepped: boolean; col: HTMLElement | null; samples: Array<{ x: number; t: number }> } | undefined;
  const centroid = (e: TouchEvent): Pt => ({ x: (e.touches[0]!.clientX + e.touches[1]!.clientX) / 2, y: (e.touches[0]!.clientY + e.touches[1]!.clientY) / 2 });
  viewport.addEventListener("touchstart", (e) => {
    if (!state.canvasLock || cx.inputLock.state || e.touches.length !== 2) return;
    const c = centroid(e);
    camera.takeOver();
    two = { x: c.x, y: c.y, cx0: cam.cx, idx0: state.snapIdx, axis: "", stepped: false, col: columnAt(document.elementFromPoint(c.x, c.y), c.x) ?? null, samples: [{ x: c.x, t: e.timeStamp }] };
  }, { passive: true, capture: true, signal });
  viewport.addEventListener("touchmove", (e) => {
    if (!two || e.touches.length !== 2) return;
    const c = centroid(e);
    if (!two.axis) {
      const dx = c.x - two.x, dy = c.y - two.y;
      if (Math.hypot(dx, dy) < 10) return;
      two.axis = Math.abs(dx) > Math.abs(dy) ? "x" : "y";
    }
    if (e.cancelable) e.preventDefault();
    if (two.axis === "y") {
      if (!two.stepped && Math.abs(c.y - two.y) > 36 && two.col) { two.stepped = true; stepWindow(two.col, Math.sign(two.y - c.y)); }
      return;
    }
    const cl = views.get(state.currentView);
    if (!cl) return;
    const st = cx.nav.stopsFor(cl);
    const lo = st.lefts[0]! + st.view / 2, hi = st.lefts[st.lefts.length - 1]! + st.view / 2;
    let x = two.cx0 - (c.x - two.x) / cam.z;
    if (x < lo) x = lo - Math.min(60, (lo - x) * 0.3); else if (x > hi) x = hi + Math.min(60, (x - hi) * 0.3);
    setActivity("pan");
    camera.drive({ cx: x });
    two.samples.push({ x: c.x, t: e.timeStamp });
    if (two.samples.length > 6) two.samples.shift();
  }, { passive: false, capture: true, signal });
  const twoEnd = (e: TouchEvent): void => {
    const t = two;
    if (!t || e.touches.length >= 2) return;
    two = undefined;
    if (t.axis !== "x") return;
    const cl = views.get(state.currentView);
    if (!cl) return;
    const first = t.samples[0]!, last = t.samples[t.samples.length - 1]!;
    const v = last.t > first.t ? (last.x - first.x) / (last.t - first.t) : 0; // px per ms, finger direction
    const projected = cam.cx - (v * 160) / cam.z;
    const allowed = Math.abs(v) > 1.2 ? 2 : 1;
    cx.nav.begin();
    cx.nav.goStop(cl, clamp(cx.nav.nearestStop(cl, projected), t.idx0 - allowed, t.idx0 + allowed));
  };
  viewport.addEventListener("touchend", twoEnd, { capture: true, signal });
  viewport.addEventListener("touchcancel", twoEnd, { capture: true, signal });
  // A tap on empty canvas (a gap between windows) clears the active window and gives up input focus, so the toolbar shows its canvas row.
  viewport.addEventListener("click", (e) => {
    if ((e.target as Element).closest(".ui-window, .cl-label, .cl-edge, button")) return;
    cx.win.setActive(undefined);
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body) active.blur();
  }, { signal });
  // A tap on a neighbour peeking in at the edge moves there.
  viewport.addEventListener("click", (e) => {
    if (!state.canvasLock || cx.inputLock.state) return;
    const colEl = (e.target as Element).closest<HTMLElement>(".cl-col");
    if (!colEl || (e.target as Element).closest("button, .ui-window-pill, .cl-port")) return;
    const first = colEl.querySelector<HTMLElement>(":scope > .ui-window");
    // The window's own box decides whether it is peeking in: its column also holds the gap, which at the last
    // stop reaches past the viewport although the window is fully shown (a tap there was swallowed every time).
    const vp = viewport.getBoundingClientRect(), r = (first ?? colEl).getBoundingClientRect();
    if (r.left > vp.left - 1 && r.right < vp.right + 1) return;
    const rec = first ? [...views.values()].flatMap((cl) => [...cl.wins.values()]).find((w) => w.card.root === first) : undefined;
    if (rec) { e.stopPropagation(); e.preventDefault(); cx.win.setActive(rec); cx.nav.begin(); cx.nav.focusWindow(rec); }
  }, { capture: true, signal });
  // While input is locked to a terminal (or to an app window or a screen, D208: its stage takes the wheel the same way), the wheel belongs to that terminal and to nothing else (D177, #113): its
  // scrollback, or the running program (mouse reporting, alternate screen: the terminal decides). The strip and the
  // canvas never move, on a wheel or on trackpad momentum. This runs in the capture phase, before any terminal or
  // column sees the event. Over the locked terminal the event goes on untouched (the terminal always consumes a
  // wheel: no native scroll, so no chaining to the strip when it reaches its top or bottom). Anywhere else on the
  // canvas it is held back and handed to the locked terminal. The work is a few property reads and one dispatch.
  viewport.addEventListener("wheel", (e) => {
    const locked = cx.inputLock.state;
    if (!locked) return;
    const host = locked.win.card.body.querySelector<HTMLElement>(".terminal-host, .aw-stage");
    if (host && host.contains(e.target as Node)) return;
    e.preventDefault();
    e.stopPropagation();
    if (!host || e.ctrlKey || e.metaKey) return;
    const r = host.getBoundingClientRect();
    const forwarded = new WheelEvent("wheel", {
      deltaX: e.deltaX, deltaY: e.deltaY, deltaMode: e.deltaMode, bubbles: true, cancelable: true, composed: true,
      clientX: r.left + r.width / 2, clientY: r.top + r.height / 2, shiftKey: e.shiftKey,
    });
    host.dispatchEvent(forwarded);
  }, { passive: false, capture: true, signal });
  // ---- who a wheel gesture belongs to: the content under the pointer, or the canvas (D118, D374, D377) -------------------
  // Scrolling never overflows to the canvas. The rule, per gesture (a run of wheel events less than 150 ms apart; momentum
  // is part of its gesture), decided by the gesture's first event:
  // - it starts over content that scrolls in some direction (a docs page, a list, a log, a wide block, the focused terminal
  //   with scrollback or a running program): the whole gesture is the content's, vertical or sideways. It scrolls natively
  //   where it can; at the content's end the rest of the gesture, momentum included, and every fresh gesture there, is
  //   swallowed. It never carries over to the canvas, and the browser's own back/forward swipe never starts.
  // - it starts over the empty canvas background: the canvas has it, and a trackpad or Magic Mouse swipe there moves to the
  //   next window or column. A window, control, overlay or scrollable page never hands a gesture to the canvas.
  // - the canvas modifier (canvas-wheel-modifier.ts) is held over the empty background, or Ctrl/Cmd (zoom) is held.
  //   Shift is not a canvas key: Shift+wheel over content scrolls it sideways, the way browsers do.
  // - an open overlay (the palette and its scrim, a popover, the sidebar) takes the canvas modifier's wheel and the canvas
  //   behind it does not move (#444, overlayTakesWheel).
  // Zoomed out to thumbnails there is no content to scroll, so the canvas has everything. The input lock is how a person
  // keeps every gesture in one window.
  let lastWheel = 0, lastSign = 0;
  /**
   * Whether the content under `target` can scroll the way the wheel goes. While the canvas is locked to windows the column
   * (or group) is the canvas's own scroller, moved by steps, so the walk stops there; a free canvas lets the column scroll.
   */
  const scrolls = (target: Element, dy: number): boolean => {
    for (let el: Element | null = target; el && el !== viewport; el = el.parentElement) {
      if (state.canvasLock && el.matches(".cl-col, .cl-group")) return false;
      if (el.classList.contains("terminal-host")) {
        // Only the focused terminal takes the wheel; an unfocused one is like any window with nothing to scroll.
        const w = state.activeWin;
        return !!(w?.card.body.contains(el) && w.binding?.wheelUse?.(dy));
      }
      // Cheap test first: most elements do not overflow, and the style read is for those that do.
      if (el.scrollHeight > el.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(el).overflowY)) return dy < 0 ? el.scrollTop > 0 : el.scrollTop + el.clientHeight < el.scrollHeight - 1;
      // A free canvas can scroll its columns, but a window must never borrow that parent range to pan under its own input.
      if (el.classList.contains("ui-window")) return false;
    }
    return false;
  };
  /**
   * Whether non-window content under `target` can scroll in any direction: a docs page, a list, a log, or the focused
   * terminal with scrollback or a program using the wheel. A gesture that starts there stays with that content, even at its
   * end. Window input is handled separately because a window with no scroll range still must not move the canvas.
   */
  const inScrollableContent = (target: Element): boolean => {
    for (let el: Element | null = target; el && el !== viewport; el = el.parentElement) {
      if (el.matches(".cl-col, .cl-group") && state.canvasLock) return false;
      if (el.classList.contains("terminal-host")) {
        const w = state.activeWin;
        return !!(w?.card.body.contains(el) && (w.binding?.wheelUse?.(-1) || w.binding?.wheelUse?.(1)));
      }
      if (el.scrollHeight > el.clientHeight + 1 || el.scrollWidth > el.clientWidth + 1) {
        const s = getComputedStyle(el);
        if ((el.scrollHeight > el.clientHeight + 1 && /auto|scroll/.test(s.overflowY)) || (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(s.overflowX))) return true;
      }
    }
    return false;
  };
  /** Whether the content under `target` can still scroll sideways the way `dx` goes (the focused terminal always takes it). */
  const scrollsSideways = (target: Element, dx: number): boolean => {
    for (let el: Element | null = target; el && el !== viewport; el = el.parentElement) {
      if (el.matches(".cl-col, .cl-group")) return false;
      if (el.classList.contains("terminal-host")) return !!state.activeWin?.card.body.contains(el);
      if (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(getComputedStyle(el).overflowX)) return dx < 0 ? el.scrollLeft > 0 : el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      if (el.classList.contains("ui-window")) return false;
    }
    return false;
  };
  /**
   * Whether an open overlay takes the wheel at `target` (#444): the command palette and its scrim, a popover (the anchored
   * ones and the window details popover), the sidebar and the other floating surfaces that carry the overlay class. The
   * palette is modal, so while it is open nothing behind it takes a wheel either. Only the canvas modifier consults this:
   * a plain wheel over a popover keeps its native scrolling, as it always did.
   */
  const overlayTakesWheel = (target: EventTarget | null): boolean =>
    (target instanceof Element && target.closest(".ui-overlay-surface, .palette-scrim, .canvas-popover") !== null) ||
    document.querySelector(".palette:not([hidden])") !== null;
  /** Which side the current gesture belongs to, decided once by its first event. */
  let owner: "canvas" | "content" = "canvas";
  /** Whether `target` is empty canvas background rather than a window, control or floating surface. */
  const isEmptyCanvas = (target: Element): boolean =>
    viewport.contains(target) && !target.closest(
      ".ui-window, .ui-overlay-surface, .palette-scrim, .canvas-popover, button, input, select, textarea, [role=button], [role=toolbar], .cl-label, .cl-edge, .cl-port, .cl-empty-add, .cl-arrow-handle, .cl-chip, .cl-toolbar, .canvas-row, #capsule",
    );
  /**
   * Routes one wheel event (D275, D374, D377). False: it belongs to the content under the pointer and goes on untouched.
   * True: the canvas handled it, or the content could not use it and it was cancelled (nothing is left to carry on).
   */
  const routeWheel = (e: WheelEvent): boolean => {
    // The modifier is only a canvas gesture over empty background. Elsewhere it is a no-op, and cancelling the event also
    // prevents the browser's own Alt+wheel history action. Ctrl/Cmd+wheel remains the explicit zoom gesture.
    const target = e.target as Element;
    const emptyCanvas = isEmptyCanvas(target);
    if (canvasModifierHeld(e) && !emptyCanvas) { e.preventDefault(); e.stopPropagation(); return true; }
    if (canvasModifierHeld(e) && overlayTakesWheel(e.target)) { e.preventDefault(); return true; }
    // Shift turns a vertical wheel into a sideways one, for content as the browser does and for bare canvas as the canvas does.
    const swap = e.shiftKey && !e.deltaX, dx = swap ? e.deltaY : e.deltaX, dy = swap ? 0 : e.deltaY;
    const now = performance.now(), sign = Math.sign(Math.abs(dx) > Math.abs(dy) ? dx : dy);
    if (now - lastWheel > 150 || sign * lastSign < 0) {
      owner = e.ctrlKey || e.metaKey || (emptyCanvas && (camera.lod !== "live" || !inScrollableContent(target))) ? "canvas" : "content";
    }
    // The pointer can cross onto a window during a canvas gesture or its momentum tail. From that event onward, the window
    // owns the scroll. This also overrides a gesture that began over empty canvas; it cannot keep panning under a window.
    if (target.closest(".ui-window") && !e.ctrlKey && !e.metaKey) owner = "content";
    lastWheel = now;
    lastSign = sign || lastSign;
    if (owner === "canvas") { canvasWheel(e); return true; }
    // The content's gesture: scroll natively where the content still can, either way; at its end the rest of it goes nowhere.
    const can = (dy !== 0 && scrolls(target, dy)) || (dx !== 0 && scrollsSideways(target, dx));
    if (!can) e.preventDefault();
    return !can;
  };
  // Firefox's own action for Alt+wheel is history back/forward (measured on Firefox 159). Cancel it anywhere outside the
  // viewport too; routeWheel pans only when that event began on empty canvas background.
  window.addEventListener("wheel", (e) => {
    if (!canvasModifierHeld(e) || viewport.contains(e.target as Node)) return;
    e.preventDefault();
    routeWheel(e);
  }, { passive: false, signal });
  const canvasWheel = (e: WheelEvent): void => {
    if (state.canvasLock) { if (cx.inputLock.state) { e.preventDefault(); return; } snapWheel(e); return; }
    if (free) { free.wheel(e); return; }
    // The free-canvas code is fetched when the lock first turns off and may still be on its way (a slow link, a busy machine). A wheel that lands
    // in that gap is kept, not dropped, and played in order once the code arrives, so Ctrl+wheel right after the toggle still zooms.
    e.preventDefault();
    if (waiting.length < MAX_WAITING_WHEELS) waiting.push(e);
  };
  /** Wheel events that arrived while the free-canvas code was loading; `loadFree` plays them when it lands. */
  const waiting: WheelEvent[] = [];
  /** A generous bound: a person's wheel in the load gap is a handful of events; this only stops a runaway stream from piling up. */
  const MAX_WAITING_WHEELS = 64;
  // Panning, pinching and zooming a free canvas are not part of the first interaction: the canvas starts locked to windows
  // (D177), and everything below is fetched the first time the lock turns off (D188). A person cannot reach the free
  // canvas without that toggle, so the code is there before the first free gesture.
  let free: { wheel(e: WheelEvent): void } | undefined;
  const loadFree = (): void => {
    if (!free) void onDemand(() => import("./gestures-free.on-demand")).then((m) => {
      if (signal.aborted) return;
      free ??= m.installFreeGestures(cx);
      // Play the wheel events that came in while loading, unless the lock came back on meanwhile (then they belong to no free canvas).
      const held = waiting.splice(0);
      if (!state.canvasLock) for (const e of held) free.wheel(e);
    });
  };
  if (!state.canvasLock) loadFree();
  signal.addEventListener("abort", cx.nav.onLockChange(() => { if (!state.canvasLock) loadFree(); }), { once: true });
  viewport.addEventListener("wheel", (e) => { routeWheel(e); }, { passive: false, signal });
  // The terminal's own wheel handler consumes the event (scrollback, or the running program) and stops it, so terminals are
  // routed here in capture, before that handler (input lock is handled above). The focused terminal keeps the gestures it can
  // use (its scrollback, or its program, D275); every other wheel over the terminal is swallowed and never reaches the canvas.
  viewport.addEventListener("wheel", (e) => {
    if (cx.inputLock.state || !(e.target as Element).closest?.(".terminal-host")) return;
    if (routeWheel(e)) e.stopPropagation();
  }, { passive: false, capture: true, signal });
}
