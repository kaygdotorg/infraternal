// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Soft viewport-edge fade for half-visible canvas windows (#641, TASTE §5).
 *
 * Why this lives on overhanging `.ui-window` elements instead of `.panes` or `.cl-viewport`:
 * - Any `mask-image` on an ancestor between `.ui-window` and `.backdrop` creates a CSS backdrop root and blinds Frosted
 *   windows' `backdrop-filter` (#256, `frosted-real.spec.ts`). Masking the overhanging window itself keeps its own
 *   backdrop blur intact because a mask applies after the element's backdrop-filter.
 * - An unconditional mask on `.panes` would also fade the left and right edges of fully-visible windows (such as a phone
 *   in Full Width mode or a wide single window). Masking only windows that straddle the left or right viewport edge
 *   leaves every fully-visible window crisp and unmasked.
 *
 * Performance invariant: zero DOM layout reads (`getBoundingClientRect`, `offsetWidth`, etc.) during pan or zoom. Each
 * view's window x-spans are derived from the layout model in `syncView` (called only when geometry changes), and each
 * camera frame does simple arithmetic to update at most the 0-2 windows crossing a viewport edge via non-inherited
 * `@property` length variables (`--cl-fade-l0/l1/r1/r0`), so descendant terminal/header elements never restyle.
 */
import { currentUiScale } from "../../../../../packages/ui/src/ui-scale";
import type { Ctx, ViewRec } from "../context";
import { COLUMN_GAP, MARGIN, boxOf, drawnWidth } from "../layout/geometry";

/** Cached horizontal span of one window in its view's local world coordinates. */
interface WindowSpan {
  el: HTMLElement;
  /** Left edge relative to `view.x`, in world px. */
  rx: number;
  /** Width of the window in world px. */
  w: number;
}

/** Last written mask stops for one window, so identical values never trigger redundant style writes. */
interface WrittenStops {
  l0: number;
  l1: number;
  r1: number;
  r0: number;
}

/** The edge-fade controller owned by the canvas context. */
export interface EdgeFade {
  /** Recomputes cached window x-spans for view `c` after a layout change. Zero DOM layout reads for tiled views. */
  syncView(c: ViewRec): void;
  /** Drops cached spans for a removed view. */
  dropView(c: ViewRec): void;
  /** Updates edge masks for the current camera transform without any DOM layout read. */
  update(t: { tx: number; ty: number; z: number; vw: number; vh: number }): void;
  /** Clears all active masks and cached spans. */
  clear(): void;
}

/** Rounds a local pixel stop to 0.5 px so sub-pixel jitter does not churn style writes. */
const snap = (v: number): number => Math.round(v * 2) / 2;

/** Builds the viewport edge-fade controller for canvas `cx`. */
export function createEdgeFade(cx: Ctx): EdgeFade {
  const spans = new Map<ViewRec, WindowSpan[]>();
  const active = new Map<HTMLElement, WrittenStops>();
  const isCoarse = typeof matchMedia === "function" ? matchMedia("(pointer: coarse)") : undefined;

  const clearEl = (el: HTMLElement): void => {
    el.removeAttribute("data-edge-fade");
    el.style.removeProperty("--cl-fade-l0");
    el.style.removeProperty("--cl-fade-l1");
    el.style.removeProperty("--cl-fade-r1");
    el.style.removeProperty("--cl-fade-r0");
  };

  const syncView = (c: ViewRec): void => {
    const list: WindowSpan[] = [];
    if (c.view.layout === "tiled") {
      const m = cx.state.metrics;
      const widths = c.view.cols.map((col) => drawnWidth(col.w, m));
      let x = MARGIN.l;
      const colX: number[] = [];
      for (let i = 0; i < widths.length; i++) {
        colX.push(x);
        x += widths[i]! + COLUMN_GAP;
      }
      for (let j = 0; j < c.view.cols.length; j++) {
        const col = c.view.cols[j]!;
        for (const wm of col.wins) {
          const rec = c.wins.get(wm.id);
          if (!rec) continue;
          if (wm.rowX !== undefined) {
            list.push({ el: rec.card.root, rx: MARGIN.l + wm.rowX, w: wm.w ?? widths[j]! });
            continue;
          }
          const span = Math.max(1, Math.min(wm.span ?? 1, widths.length - j));
          let w = 0;
          for (let k = 0; k < span; k++) w += widths[j + k]!;
          w += COLUMN_GAP * (span - 1);
          list.push({ el: rec.card.root, rx: colX[j]!, w });
        }
      }
    } else {
      for (const n of c.view.nodes) {
        const rec = c.wins.get(n.id);
        if (!rec) continue;
        // Graph cards have a fixed CSS width (14.5 rem / 16 rem); reading offsetWidth once at sync keeps update() layout-free.
        const w = rec.card.root.offsetWidth || 240;
        list.push({ el: rec.card.root, rx: MARGIN.l + n.x, w });
      }
    }
    spans.set(c, list);
  };

  const dropView = (c: ViewRec): void => {
    const list = spans.get(c);
    if (list) {
      for (const item of list) {
        if (active.delete(item.el)) clearEl(item.el);
      }
      spans.delete(c);
    }
  };

  const update = (t: { tx: number; ty: number; z: number; vw: number; vh: number }): void => {
    const { tx, z, vw } = t;
    if (vw <= 0 || z <= 0) return;
    // Matches `--r-lg` (1.125 rem) in screen pixels at the current UI scale without a layout read.
    const fadePx = 18 * currentUiScale() * (isCoarse?.matches ? 1 : 1.1);
    const next = new Set<HTMLElement>();

    for (const c of cx.views.values()) {
      const list = spans.get(c);
      if (!list || !list.length) continue;
      const box = boxOf(c.view, cx.state.metrics);
      const viewL = c.x * z + tx;
      const viewR = (c.x + box.w) * z + tx;
      // Fast reject: view is completely off-screen or completely inside the horizontal viewport.
      if (viewR <= 0 || viewL >= vw || (viewL >= -0.5 && viewR <= vw + 0.5)) continue;

      for (const item of list) {
        const screenL = (c.x + item.rx) * z + tx;
        const screenR = screenL + item.w * z;
        // Skip windows completely outside the horizontal viewport or completely inside it.
        if (screenR <= 0.5 || screenL >= vw - 0.5) continue;
        const overL = screenL < -0.5;
        const overR = screenR > vw + 0.5;
        if (!overL && !overR) continue;

        const visL = Math.max(0, screenL);
        const visR = Math.min(vw, screenR);
        const visW = Math.max(0, visR - visL);
        const fadeScreen = Math.min(fadePx, visW * 0.45);
        const l0 = overL ? snap(-screenL / z) : 0;
        const l1 = overL ? snap((-screenL + fadeScreen) / z) : 0;
        const r0 = overR ? snap((screenR - vw) / z) : 0;
        const r1 = overR ? snap((screenR - vw + fadeScreen) / z) : 0;

        next.add(item.el);
        const prev = active.get(item.el);
        if (prev && prev.l0 === l0 && prev.l1 === l1 && prev.r1 === r1 && prev.r0 === r0) continue;
        if (!prev) item.el.setAttribute("data-edge-fade", "");
        item.el.style.setProperty("--cl-fade-l0", `${l0}px`);
        item.el.style.setProperty("--cl-fade-l1", `${l1}px`);
        item.el.style.setProperty("--cl-fade-r1", `${r1}px`);
        item.el.style.setProperty("--cl-fade-r0", `${r0}px`);
        active.set(item.el, { l0, l1, r1, r0 });
      }
    }

    for (const el of [...active.keys()]) {
      if (!next.has(el)) {
        active.delete(el);
        clearEl(el);
      }
    }
  };

  const clear = (): void => {
    for (const el of active.keys()) clearEl(el);
    active.clear();
    spans.clear();
  };

  return { syncView, dropView, update, clear };
}
