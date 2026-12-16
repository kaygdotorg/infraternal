// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How long the shell's palette takes to show its rows (#1090). Each sample starts at the press of the Search button and ends at
 * the first animation frame after a result row is in the list, read with `performance.now()` inside the page, so no test-side
 * wait is ever part of a number.
 *
 *  - First open: a new browser context, the shell drawn, then one press of Search. This is the open a person makes on a fresh page.
 *  - Later opens: in the same page, Escape and Search again, many times.
 *  - A query right after each open: the time from typing "shell" until its rows are listed, so an open that only shows rows
 *    while the search worker is still starting does not hide a slow first keystroke.
 *
 * It prints the median and 95th percentile of each and writes every sample, with the search worker's messages of the first open
 * (when each was posted and answered), to `palette-open.json` in the evidence folder. `PALETTE_BENCH_RUNS` sets how many first
 * opens it takes (20 by default); each one also takes the same number of later opens.
 *
 * A sample whose rows never come within 30 s is counted as stuck, with what the list said and the worker's messages, and ends
 * that page's run.
 *
 * Tagged `@perf`: the numbers mean something only on a quiet machine, so shared hosts leave it out (`TRACER_PERF=1` runs it).
 * The budgets it asserts are the issue's: rows on the first frame a person can see, whatever the index is doing.
 */
import { writeFileSync } from "node:fs";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** How many fresh pages are measured, and how many later opens in each. */
const RUNS = Number(process.env.PALETTE_BENCH_RUNS ?? "20");
/** The 95th percentile a first open may take, in milliseconds: the first open builds every row's DOM (133 ms measured on hd01). */
const FIRST_OPEN_P95_MS = 200;
/** The 95th percentile a later open may take, in milliseconds. */
const LATER_OPEN_P95_MS = 50;
/** The 95th percentile a query typed right after a later open may take, in milliseconds. The first open's query is reported, not held to it. */
const LATER_QUERY_P95_MS = 50;

/** The sample at fraction `p` of the sorted samples. */
const percentile = (samples: number[], p: number): number => samples.slice().sort((a, b) => a - b)[Math.min(samples.length - 1, Math.floor(samples.length * p))]!;

/** One message to or from a search worker, in page time. */
interface WorkerEvent { kind: "new" | "post" | "reply"; command?: string | undefined; at: number }

/** How long a sample may wait for rows before it is counted as stuck, in milliseconds. A stuck palette is reported, not timed. */
const STUCK_MS = 30_000;

/** One sample: the milliseconds until rows were listed, or what the list said when it gave up waiting. */
type Sample = { ms: number } | { stuck: string };

/**
 * Runs one step in the page (press Search, or type `text` into the open palette in one input event) and resolves the
 * milliseconds until the first frame with a result row in the list. The palette paints "Searching…" with no rows while the
 * worker answers, so only a `.result` counts. After {@link STUCK_MS} it resolves with the list's text instead.
 */
function timeRows(page: Page, text?: string): Promise<Sample> {
  return page.evaluate(([query, limit]) => new Promise<Sample>((done, fail) => {
    const list = document.querySelector("#palette-results");
    const input = document.querySelector<HTMLInputElement>("#palette-input");
    const button = document.querySelector<HTMLElement>(".sh-search-button:not([hidden])")
      ?? [...document.querySelectorAll<HTMLElement>("button")].find((b) => b.getAttribute("aria-label") === "Search");
    if (!list || !input || !button) { fail(new Error("no palette list, field or Search button")); return; }
    const start = performance.now();
    let watch: MutationObserver | undefined;
    const giveUp = setTimeout(() => { watch?.disconnect(); done({ stuck: list.textContent ?? "" }); }, limit);
    const finish = (): void => { clearTimeout(giveUp); requestAnimationFrame(() => done({ ms: performance.now() - start })); };
    if (query === undefined) button.click();
    else { input.value = query; input.dispatchEvent(new Event("input", { bubbles: true })); }
    if (list.querySelector(".result")) { finish(); return; }
    watch = new MutationObserver(() => {
      if (!list.querySelector(".result")) return;
      watch?.disconnect();
      finish();
    });
    watch.observe(list, { childList: true, subtree: true });
  }), [text, STUCK_MS] as const);
}

/** Opens the product shell at a phone width with the mock mesh, as shell-parity.spec does. */
async function openShell(page: Page): Promise<void> {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
  await page.addInitScript(() => {
    localStorage.setItem("tracer.app-shell", "on");
    // Every message to and from a search worker, so the first open's time can be split into start, load, build and query.
    const events: { kind: string; command?: string | undefined; at: number }[] = [];
    (window as unknown as { __workerEvents: typeof events }).__workerEvents = events;
    const Base = window.Worker;
    window.Worker = class extends Base {
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options);
        events.push({ kind: "new", command: String(url).split("/").pop(), at: performance.now() });
        const post = this.postMessage.bind(this) as (message: unknown, transfer?: Transferable[]) => void;
        this.postMessage = ((message: { kind?: string }, transfer?: Transferable[]) => {
          events.push({ kind: "post", command: message?.kind, at: performance.now() });
          post(message, transfer);
        }) as Worker["postMessage"];
        this.addEventListener("message", () => events.push({ kind: "reply", at: performance.now() }));
      }
    };
  });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  await expect(page.locator(".sh-root .ui-grouped-row:visible, .sh-root .ui-kv-row:visible").first()).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** Closes the palette and waits until it is hidden, so the next press opens it again. */
async function closePalette(page: Page): Promise<void> {
  await page.keyboard.press("Escape");
  await expect(page.locator("#palette")).toBeHidden();
}

test("@perf the shell palette shows rows on its first frame, first open and later opens (#1090)", async ({ browser }) => {
  test.setTimeout(60_000 + RUNS * 90_000);
  const samples = { first: [] as number[], later: [] as number[], firstQuery: [] as number[], laterQuery: [] as number[] };
  const stuck: { run: number; step: string; list: string; worker: WorkerEvent[] }[] = [];
  let firstWorker: WorkerEvent[] = [];
  for (let run = 0; run < RUNS; run++) {
    const context = await browser.newContext({ hasTouch: true, isMobile: true });
    const page = await context.newPage();
    await openShell(page);
    const mark = await page.evaluate(() => performance.now());
    const worker = async (): Promise<WorkerEvent[]> => (await page.evaluate(() => (window as unknown as { __workerEvents: WorkerEvent[] }).__workerEvents))
      .filter((event) => event.at >= mark).map((event) => ({ ...event, at: Math.round((event.at - mark) * 10) / 10 }));
    /** Takes one sample into `into`; false when the palette got stuck, which ends this page's run. */
    const take = async (step: keyof typeof samples, text?: string): Promise<boolean> => {
      const sample = await timeRows(page, text);
      if ("ms" in sample) { samples[step].push(sample.ms); return true; }
      stuck.push({ run, step, list: sample.stuck, worker: await worker() });
      return false;
    };
    let going = await take("first") && await take("firstQuery", "shell");
    if (run === 0) firstWorker = await worker();
    for (let again = 0; going && again < RUNS; again++) {
      await closePalette(page);
      going = await take("later") && await take("laterQuery", "shell");
    }
    await context.close();
  }
  const summary = (values: number[]) => ({
    runs: values.length, median: percentile(values, 0.5), p95: percentile(values, 0.95), max: Math.max(...values),
  });
  const report = {
    first: summary(samples.first), later: summary(samples.later),
    firstQuery: summary(samples.firstQuery), laterQuery: summary(samples.laterQuery),
    stuck: stuck.length, samples, stuckRuns: stuck, firstWorker,
  };
  writeFileSync(tracerEvidencePath("palette-open.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ first: report.first, later: report.later, firstQuery: report.firstQuery, laterQuery: report.laterQuery, stuck: report.stuck }));
  expect(report.stuck, "samples whose rows never came").toBe(0);
  expect(report.first.p95, "first open, 95th percentile (ms)").toBeLessThanOrEqual(FIRST_OPEN_P95_MS);
  expect(report.later.p95, "later opens, 95th percentile (ms)").toBeLessThanOrEqual(LATER_OPEN_P95_MS);
  expect(report.laterQuery.p95, "a query after a later open, 95th percentile (ms)").toBeLessThanOrEqual(LATER_QUERY_P95_MS);
});
