/**
 * Navigation: the canvas lock, the stops it rests on, and every way the camera is sent somewhere (D177).
 *
 * Locked (the default, re-enabled on every view switch or fly-to), the camera is fixed to the current view at the
 * zoom where the view is as tall as the viewport and rests only on a stop: one per column. Horizontal gestures
 * move between stops, vertical ones between the windows of a column. No zoom, no free pan. Unlocked, the canvas
 * is free (pan, zoom, thumbnails); unlocking never moves the camera, and the overview is its own action.
 *
 * This module owns `currentView`, `canvasLock` and `snapIdx` (on the shared state), and tells listeners when the
 * lock changes so the buttons and the toolbar row can repaint.
 */
import type { Ctx, ViewRec, WinRec } from "../context";
import type { ViewId } from "../model/types";
import { COLUMN_GAP, type Rect } from "../layout/geometry";
import { columnEls, scrollToWindow } from "../layout/columns";
import { drawnWidthOf } from "../layout/column-els";
import { isFreeView, nearestStop as nearest, stopsFor as stops, type Stops } from "../layout/stops";
import { onDemand } from "../../on-demand";
import { bounds, clamp, type Cam } from "./camera";

/** Every way the camera is sent somewhere, the canvas lock and its stops; built once per canvas by {@link createNav} and shared as `cx.nav`. */
export interface Nav {
  stopsFor(c: ViewRec): Stops;
  nearestStop(c: ViewRec, cx: number): number;
  /** `band` is the row the camera will show; absent, the row drawn nearest the middle of the screen. */
  goStop(c: ViewRec, i: number, instant?: boolean, band?: number): void;
  /**
   * In a view of rows of windows (Settings): the window in view. Its column is the camera's stop (a window at the first or last
   * stop sits at the screen's edge, not its middle) and its row is the band drawn nearest the middle of the screen. The breadcrumb
   * names it and the active window follows it (D323).
   */
  windowInView(c: ViewRec): string | undefined;
  /** Sets the lock and repaints; does not move the camera. */
  applyCanvasLock(on: boolean): void;
  /** Sets the lock; turning it on snaps to the nearest stop of the current view. */
  setCanvasLock(on: boolean, instant?: boolean): void;
  /** All views at once: frees the canvas and flies out to fit everything. */
  showOverview(instant?: boolean): void;
  overviewCam(): Cam;
  flyView(id: ViewId, instant?: boolean): void;
  /** Flies to a window: snapped to its column's stop, with the column scrolled to the window. */
  focusWindow(rec: WinRec, instant?: boolean, keepFree?: boolean): void;
  /** After the camera rests: the view that contains the camera centre (else the nearest) becomes the current one. */
  updateCurrentView(): void;
  /** The camera or a row came to rest: see `follow`. */
  settled(): void;
  /** Listens for lock changes (and the first paint). */
  onLockChange(listener: () => void): () => void;
  /**
   * Starts a navigation the person asked for (a palette row, a link, a tap on a breadcrumb or a view) and returns its check:
   * true until a newer navigation starts. A navigation that waits before it moves the camera (a Settings lookup, an
   * on-demand chunk) asks its check after the wait and does nothing when it is false, so an older request can never
   * override a newer one (#775). Call it synchronously, when the request is made, not after a wait.
   *
   * Automatic camera moves (a relayout framing the active window again, the fallback when a view disappears) never start
   * one: they must not cancel what the person asked for. Actions that move nothing (input lock, share) do not either.
   * It is one counter: no timer, nothing runs while idle.
   */
  begin(): NavCheck;
  /**
   * Runs `run` with every camera move ignored (flyView, focusWindow, goStop, showOverview, setCanvasLock): a window it opens is
   * made and kept, but the camera stays where the person is. For an action that creates something and finishes after a newer
   * navigation started (its check from `begin` is false): the newest navigation the person asked for wins (#775). Only the
   * synchronous part of `run` is held.
   */
  hold(run: () => void): void;
}

/** The check of one navigation request: true while no newer request has started (see {@link Nav.begin}). */
export type NavCheck = () => boolean;

/** Builds the camera and view navigation actions shared by all Canvas controls. */
export function createNav(cx: Ctx): Nav {
  const { camera, state, views, world, viewport } = cx;
  const cam = camera.cam;
  const listeners = new Set<() => void>();
  const paintLock = (): void => {
    world.toggleAttribute("data-snap", state.canvasLock);
    viewport.toggleAttribute("data-snap", state.canvasLock);
    for (const l of listeners) l();
  };
  const baseStops = (c: ViewRec): Stops => stops(c.view, cx.view.contentRect(c), camera.vw, camera.vh, state.metrics.narrow, state.metrics.minW, state.metrics.maxW);
  const stopsFor = (c: ViewRec): Stops => {
    const base = baseStops(c);
    const active = state.activeWin;
    return (active?.owner === c ? rows?.resizedStops(c, base, active.model.row) : undefined) ?? base;
  };
  const nearestStop = (c: ViewRec, x: number): number => nearest(stopsFor(c), x);
  const rowGroups = (c: ViewRec): boolean => c.view.layout === "tiled" && c.view.cols.some((col) => col.group !== undefined);
  // The rules for a view of rows of windows (Settings) load once such a view exists (D188): `camera/rows.on-demand.ts`.
  let rows: import("./rows.on-demand").Rows | undefined, rowsLoading = false;
  const ensureRows = (c: ViewRec): void => {
    if (rows || rowsLoading || !rowGroups(c)) return;
    rowsLoading = true;
    void onDemand(() => import("./rows.on-demand")).then((m) => { rows = m.createRows(cx, baseStops, (v, i) => { goStop(v, i); }); }, () => { rowsLoading = false; });
  };
  /** Resolves the next stop in the band the camera will show. */
  const snapCam = (c: ViewRec, i: number, band?: number): Cam => {
    const st = baseStops(c);
    ensureRows(c);
    const row = band ?? rows?.bandInView(c);
    const resized = rows?.resizedStops(c, st, row);
    // In a view of rows the stops are the columns' up to the end of the row being shown, and then the end itself (the last window,
    // whole on screen) if no column's stop reaches it. Stepping past it stays there.
    const limit = resized ? undefined : rows?.limit(c, st, row);
    const stops = resized?.lefts ?? (limit === undefined ? st.lefts : [...st.lefts.filter((l) => l <= limit), ...(st.lefts.some((l) => Math.abs(l - limit) < 2) ? [] : [limit])]);
    const idx = clamp(i, 0, stops.length - 1), left = stops[idx]!;
    state.snapIdx = idx;
    return { cx: left + st.view / 2, cy: st.cy, z: st.z };
  };
  /**
   * Sets the canvas lock and redraws everything that shows it: the lock controls and the top pill, which reads "All views"
   * while the canvas is free. The pill cannot wait for the camera: a view with one stop that is already framed (a large
   * Mesh) locks without any change of detail that would repaint it (#649).
   */
  const applyCanvasLock = (on: boolean): void => {
    state.canvasLock = on;
    paintLock();
    cx.pill.paint();
  };
  // How many `hold` calls are running: while it is above zero no camera move starts (see Nav.hold).
  let held = 0;
  const goStop = (c: ViewRec, i: number, instant = false, band?: number): void => { if (!held) camera.flyTo(() => snapCam(c, i, band), instant); };
  const overviewCam = (): Cam => {
    const frames = [...views.values()].map(cx.view.frameOf);
    if (!frames.length) return camera.fit({ x: 0, y: 0, w: 1, h: 1 }, 0.92, 1);
    // Room above each frame for the view's label.
    const withLabels: Rect[] = frames.map((f) => ({ x: f.x, y: f.y - 70, w: f.w, h: f.h + 70 }));
    return camera.fit(bounds(withLabels), 0.92, 1);
  };
  const flyView = (id: ViewId, instant = false): void => {
    const c = views.get(id);
    if (!c || held) return;
    state.currentView = id;
    // A graph too big to snap node by node opens fitted whole and free: zoom into a cluster from there.
    applyCanvasLock(!isFreeView(c.view));
    goStop(c, 0, instant);
  };
  let settleTimer = 0;
  const settle = (): void => { window.clearTimeout(settleTimer); settleTimer = window.setTimeout(() => { rows?.follow(); }, 160); };
  viewport.addEventListener("scroll", settle, { capture: true, passive: true, signal: cx.signal });
  // The number of the newest navigation request (see Nav.begin); only ever increases.
  let newest = 0;
  return {
    begin() { const mine = ++newest; return () => mine === newest; },
    hold(run) { held++; try { run(); } finally { held--; } },
    settled: settle,
    stopsFor, nearestStop, goStop, windowInView: (c) => rows?.windowInView(c), applyCanvasLock, overviewCam, flyView,
    setCanvasLock(on, instant = false) {
      if (held) return;
      applyCanvasLock(on);
      const c = views.get(state.currentView);
      if (on && c) goStop(c, nearestStop(c, cam.cx), instant);
    },
    showOverview(instant = false) { if (held) return; applyCanvasLock(false); camera.flyTo(overviewCam, instant); },
    focusWindow(rec, instant = false, keepFree = false) {
      if (held) return;
      const c = rec.owner;
      if (keepFree && !state.canvasLock) {
        // The canvas lock stays off until a view switch or a fly-in: centre the window at the current zoom.
        const r = camera.worldRect(rec.card.root);
        camera.flyTo(() => ({ cx: r.x + r.w / 2, cy: r.y + r.h / 2, z: cam.z }), instant);
        return;
      }
      if (c.view.layout !== "tiled") { flyView(c.view.id, instant); return; }
      state.currentView = c.view.id; applyCanvasLock(true);
      const colEl = rec.card.root.parentElement as HTMLElement;
      const cols = columnEls(c.colsEl);
      let left = 0;
      for (const col of cols) { if (col === colEl) break; left += (drawnWidthOf(col) || state.metrics.colW) + COLUMN_GAP; }
      // The stop that frames this column: stops are centred on their column (when the viewport is wider than it), so the
      // column's centre is compared with the stops' centres. Comparing its left edge with a stop's left edge picked the
      // NEXT column's stop on a wide viewport, which left the window at the screen's left edge, or off it, with its
      // neighbour out of view (#141).
      const colW = drawnWidthOf(colEl) || state.metrics.colW;
      const st = baseStops(c);
      const content = cx.view.contentRect(c).x;
      // A window of a group (D212): when the whole group fits the viewport, the camera rests on the group's middle, so a
      // half is never framed with the other half and the spanning window's header cut off the screen (the minimum shift).
      const group = colEl.parentElement?.classList.contains("cl-group") ? colEl.parentElement : undefined;
      const members = group ? [...group.querySelectorAll<HTMLElement>(":scope > .cl-col")] : [];
      const gw = members.reduce((sum, col) => sum + drawnWidthOf(col), 0) + COLUMN_GAP * Math.max(0, members.length - 1);
      const resized = rows?.resizedStops(c, st, rec.model.row);
      if (resized && rec.model.rowX !== undefined) {
        const centre = content + rec.model.rowX + (rec.model.w ?? colW) / 2;
        goStop(c, nearest(resized, centre), instant, rec.model.row);
      } else if (group && gw <= st.view) {
        const first = members[0]!;
        let gLeft = 0;
        for (const col of cols) { if (col === first) break; gLeft += (drawnWidthOf(col) || state.metrics.colW) + COLUMN_GAP; }
        const centre = content + gLeft + gw / 2;
        state.snapIdx = nearest(st, centre);
        camera.flyTo(() => ({ cx: centre, cy: st.cy, z: st.z }), instant);
      } else {
        // The stop that frames this column: stops are centred on their column (when the viewport is wider than it), so the
        // column's centre is compared with the stops' centres. Comparing its left edge with a stop's left edge picked the
        // NEXT column's stop on a wide viewport, which left the window at the screen's left edge, or off it, with its
        // neighbour out of view (#141).
        goStop(c, nearest(st, content + left + colW / 2), instant, rec.model.row);
      }
      scrollToWindow(colEl, rec.card.root, instant);
    },
    updateCurrentView() {
      // The view actually framed: the one whose frame contains the camera centre; between views (free panning) the
      // one whose frame is nearest. Distance to a frame's centre is wrong for a wide view (Settings' last window is
      // nearer to its neighbour's centre than to its own), so it is never used.
      let best: ViewRec | undefined, bestD = Infinity;
      for (const c of views.values()) {
        const f = cx.view.frameOf(c);
        const dx = Math.max(f.x - cam.cx, 0, cam.cx - (f.x + f.w)), dy = Math.max(f.y - cam.cy, 0, cam.cy - (f.y + f.h));
        const d = Math.hypot(dx, dy);
        if (d < bestD) { best = c; bestD = d; }
      }
      if (best && best.view.id !== state.currentView) { state.currentView = best.view.id; cx.pill.paint(); cx.toolbar?.phone?.paint(); }
    },
    onLockChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
  };
}
