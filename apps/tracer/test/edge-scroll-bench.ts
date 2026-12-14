// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Cost bench for the scroll edge (`packages/ui/src/edge.ts`, #1031, #1016): what an edge costs on a scroll, when several
 * are laid at once, and when several are moved at once. Bundled into a static page by `edge-scroll-bench.spec.ts`.
 *
 * One page with a long scroller (2,000 rows of text, a thread or a log) and top and bottom edges on it. Phases:
 *  - `scroll-clean`: scroll events with the layout up to date: the edge's own cost per scroll;
 *  - `scroll-dirty`: a scroll handler registered before the edges writes a row's padding first (as a tint pass or a heading
 *    that follows the scroll does), so any layout read in the edge's handler lays the page out;
 *  - `mount-each` / `mount-together`: three new boxes get both edges each, laid one by one (`attachEdge`) or together
 *    (`attachEdges`), as the sidebar does;
 *  - `move-each` / `move-together`: the two edges of the long scroller change size and are placed again, one by one
 *    (`update`) or together (`updateEdges`), as the page frame's `sh:edges` does;
 *  - `append-row`: one row is added to the long scroller per step, as a log or a thread grows, and the edges' child watch
 *    answers it.
 * Each phase reports the time of the work it times, per step (mean, p50, p95, in ms). The spec adds the count of layouts and
 * style recalculations inside each phase from a Chromium trace (`layoutsByPhase`), which is the number that does not depend
 * on the machine. Times are for people to read, never a pass line (no wall-clock asserts in tests).
 */
import { attachEdge, attachEdges, updateEdges, type Edge, type EdgeOptions } from "../../../packages/ui/src/edge";

/** Rows in the long scroller. */
const ROWS = 2000;
/** Steps per phase. */
const STEPS = 200;

/** The time of one phase's steps, in milliseconds. */
export interface EdgePhase { phase: string; steps: number; meanMs: number; p50Ms: number; p95Ms: number }
/** Everything the bench measured and where. */
export interface EdgeBenchReport { userAgent: string; viewport: string; phases: EdgePhase[] }

/** Summarises the step times of one phase. */
function summary(phase: string, times: number[]): EdgePhase {
  const sorted = [...times].sort((a, b) => a - b);
  const at = (p: number): number => Number((sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] ?? 0).toFixed(4));
  const mean = times.reduce((a, b) => a + b, 0) / Math.max(1, times.length);
  return { phase, steps: times.length, meanMs: Number(mean.toFixed(4)), p50Ms: at(0.5), p95Ms: at(0.95) };
}

/** Marks a phase's start and end in the trace, so the spec can count layouts inside it. */
async function marked(name: string, run: () => Promise<number[]> | number[]): Promise<EdgePhase> {
  // sleep: let the frame before the phase paint, so its layout is not counted in the phase
  await new Promise((done) => setTimeout(done, 50));
  performance.mark(`edge-bench:${name}:start`);
  const times = await run();
  performance.mark(`edge-bench:${name}:end`);
  return summary(name, times);
}

/** A positioned box with a scroller of `rows` text rows in it, added to `stage`. */
function scrollerIn(stage: HTMLElement, rows: number, height: number): HTMLElement {
  const box = document.createElement("div");
  box.style.cssText = `position:relative;height:${height}px;overflow:hidden`;
  const scroller = document.createElement("div");
  scroller.style.cssText = "height:100%;overflow:auto;font:14px/20px system-ui,sans-serif";
  scroller.innerHTML = Array.from({ length: rows }, (_, i) => `<div style="padding:4px 12px">Row ${i + 1}: a line of text that wraps on a phone and not on a desktop</div>`).join("");
  box.append(scroller);
  stage.append(box);
  return scroller;
}

/** Both edges of a box, each the given length. */
const both = (scroller: HTMLElement, length: () => number): Array<readonly [HTMLElement, EdgeOptions]> =>
  (["top", "bottom"] as const).map((side) => [scroller, { side, size: length, run: () => 24 }] as const);

/** Runs every phase and returns the report; also left on `globalThis.__edgeBenchReport`. */
export async function runEdgeBench(): Promise<EdgeBenchReport> {
  const stage = document.createElement("main");
  document.body.append(stage);
  const scroller = scrollerIn(stage, ROWS, 600);
  const range = (): number => scroller.scrollHeight - scroller.clientHeight;
  // Registered before the edges, so they run first and last around the edges' own scroll handlers.
  let driving = false, dirty = false, began = 0;
  const times: number[] = [];
  const nudged = scroller.children[0] as HTMLElement;
  scroller.addEventListener("scroll", () => {
    if (!driving) return;
    if (dirty) nudged.style.paddingTop = nudged.style.paddingTop === "5px" ? "4px" : "5px";
    began = performance.now();
  });
  let length = 48;
  const edges = attachEdges(both(scroller, () => length));
  scroller.addEventListener("scroll", () => { if (driving) times.push(performance.now() - began); });
  /** Scrolls by script, one synchronous event per step, timing only the edges' handlers. */
  const scrolls = (withWrite: boolean): number[] => {
    times.length = 0;
    driving = true;
    dirty = withWrite;
    const top = range();
    for (let i = 0; i < STEPS; i++) {
      scroller.scrollTop = (i * 37) % top;
      scroller.dispatchEvent(new Event("scroll"));
    }
    driving = false;
    return [...times];
  };
  const phases: EdgePhase[] = [];
  phases.push(await marked("scroll-clean", () => scrolls(false)));
  phases.push(await marked("scroll-dirty", () => scrolls(true)));
  /** Lays both edges on three new boxes, one by one or together, after a write; times the laying. */
  const mounts = (together: boolean): number[] => {
    const out: number[] = [];
    for (let i = 0; i < STEPS / 4; i++) {
      const boxes = [0, 1, 2].map(() => scrollerIn(stage, 40, 120));
      const list = boxes.flatMap((box) => both(box, () => 24));
      const started = performance.now();
      const laid: Edge[] = together ? attachEdges(list) : list.map(([box, options]) => attachEdge(box, options));
      out.push(performance.now() - started);
      for (const edge of laid) edge.dispose();
      for (const box of boxes) box.parentElement!.remove();
    }
    return out;
  };
  phases.push(await marked("mount-each", () => mounts(false)));
  phases.push(await marked("mount-together", () => mounts(true)));
  /** Changes the edges' length and places both again, one by one or together; times the placing. */
  const moves = (together: boolean): number[] => {
    const out: number[] = [];
    for (let i = 0; i < STEPS; i++) {
      length = length === 48 ? 56 : 48;
      const started = performance.now();
      if (together) updateEdges(edges); else for (const edge of edges) edge.update();
      out.push(performance.now() - started);
    }
    return out;
  };
  phases.push(await marked("move-each", () => moves(false)));
  phases.push(await marked("move-together", () => moves(true)));
  /** Appends one row per step and times it up to the end of the edges' child watch, which runs as a microtask after it. */
  const appends = async (): Promise<number[]> => {
    const out: number[] = [];
    for (let i = 0; i < STEPS; i++) {
      const row = document.createElement("div");
      row.textContent = `Row ${ROWS + i + 1}: appended`;
      const started = performance.now();
      scroller.append(row);
      // The observers' callbacks were queued by the append, so they run before this await resumes.
      await Promise.resolve();
      out.push(performance.now() - started);
    }
    return out;
  };
  phases.push(await marked("append-row", appends));
  const report: EdgeBenchReport = { userAgent: navigator.userAgent, viewport: `${innerWidth}x${innerHeight}`, phases };
  (globalThis as { __edgeBenchReport?: EdgeBenchReport }).__edgeBenchReport = report;
  return report;
}

/** One event of a Chromium trace, as much of it as {@link layoutsByPhase} reads. */
export interface TraceEvent { name: string; ph: string; ts: number; tid: number; cat?: string }

/**
 * Counts, from a Chromium trace taken while the bench ran, the layouts (`Layout`) and style recalculations
 * (`UpdateLayoutTree`) on the page's main thread inside each phase's marks. Runs in the spec, not the page.
 */
export function layoutsByPhase(events: readonly TraceEvent[]): Record<string, { layouts: number; styles: number }> {
  const marks = events.filter((e) => e.name.startsWith("edge-bench:"));
  const main = marks[0]?.tid;
  const out: Record<string, { layouts: number; styles: number }> = {};
  for (const start of marks.filter((e) => e.name.endsWith(":start"))) {
    const phase = start.name.slice("edge-bench:".length, -":start".length);
    const end = marks.find((e) => e.name === `edge-bench:${phase}:end`);
    if (!end) continue;
    const inside = events.filter((e) => e.tid === main && e.ts >= start.ts && e.ts <= end.ts && (e.ph === "X" || e.ph === "B"));
    out[phase] = { layouts: inside.filter((e) => e.name === "Layout").length, styles: inside.filter((e) => e.name === "UpdateLayoutTree").length };
  }
  return out;
}
