// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Runs the scroll edge's cost bench (`edge-scroll-bench.ts`, #1031, #1016) in Chromium with a trace, and writes
 * `edge-bench/report.json`: the time per step of each phase and the layouts and style recalculations counted inside it.
 *
 * The page is bundled from the real `packages/ui/src/edge.ts`. The spec asserts only that every phase ran its steps and that
 * the trace saw each phase: time is for people to read, not a pass line, and the counts are compared by hand between two
 * revisions in the issue.
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, test } from "playwright/test";
import { layoutsByPhase, type EdgeBenchReport, type TraceEvent } from "./edge-scroll-bench";
import { tracerEvidencePath } from "./evidence-path";

/** Bundles the bench into one script for a blank page; returns its text. */
function bundle(): string {
  const dir = mkdtempSync(join(tmpdir(), "edge-bench-"));
  const entry = join(dir, "entry.ts");
  writeFileSync(entry, `import { runEdgeBench } from ${JSON.stringify(resolve(import.meta.dirname, "edge-scroll-bench.ts"))};\nvoid runEdgeBench();\n`);
  const js = join(dir, "bench.js");
  execFileSync("bun", ["build", entry, "--target=browser", "--format=iife", `--outfile=${js}`], { stdio: "pipe" });
  return readFileSync(js, "utf8");
}

test("the scroll edge's cost per scroll, per mount and per move", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the layout counts come from a Chromium trace");
  test.setTimeout(60_000);
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  try {
    const page = await context.newPage();
    const html = `<!doctype html><html><head><meta charset="utf-8"></head><body style="margin:0"><script>${bundle()}</script></body></html>`;
    await page.route("http://bench.test/**", (route) => route.fulfill({ contentType: "text/html", body: html }));
    const tracePath = tracerEvidencePath("edge-bench", "trace.json");
    await browser.startTracing(page, { path: tracePath, categories: ["devtools.timeline", "blink.user_timing"] });
    await page.goto("http://bench.test/");
    await page.waitForFunction(() => (globalThis as { __edgeBenchReport?: unknown }).__edgeBenchReport !== undefined, undefined, { timeout: 40_000 });
    await browser.stopTracing();
    const report = await page.evaluate(() => (globalThis as { __edgeBenchReport?: unknown }).__edgeBenchReport) as EdgeBenchReport;
    const trace = JSON.parse(readFileSync(tracePath, "utf8")) as { traceEvents: TraceEvent[] };
    const counts = layoutsByPhase(trace.traceEvents);
    const out = { ...report, counts };
    writeFileSync(tracerEvidencePath("edge-bench", "report.json"), JSON.stringify(out, null, 1));
    console.log(`EDGEBENCH ${JSON.stringify(out)}`);
    for (const phase of report.phases) {
      expect(phase.steps, `${phase.phase} ran its steps`).toBeGreaterThan(0);
      expect(counts[phase.phase], `${phase.phase} is in the trace`).toBeDefined();
    }
  } finally {
    await context.close();
  }
});
