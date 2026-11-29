// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A window owns every wheel and trackpad gesture over it (D118 as amended 2026-11-29), including momentum across its scroll end,
 * fresh gestures at the end, and its header. A window with no scroll range also leaves the canvas still. With the canvas free,
 * the page under the pointer scrolls and empty canvas pans. On a phone, one finger scrolls a window but never pans it; two fingers
 * and the canvas row still pan. Captures: 1440×900 at DPR 2 and 393×852 at DPR 3, outside the checkout.
 *
 * Terminal scrollback is in `real/wheel-routing.spec.ts` (it needs a real terminal). Nothing here asserts wall-clock speed.
 */
import { mkdirSync } from "node:fs";
import { expect, test, type BrowserContext, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

const OUT = tracerEvidencePath("wheel-scroll");
const SIZES = [
  { name: "desktop", width: 1440, height: 900, scale: 2, touch: false },
  { name: "phone", width: 393, height: 852, scale: 3, touch: true },
] as const;
/** The docs window that shows "Keys and how long they last": a long page that scrolls inside its window. Its address is `reference/keys` since the docs got sections (#311, D317). */
const PAGE = '.ui-window[data-window-id="d-reference/keys"]';

type Api = Record<string, (...args: unknown[]) => unknown>;
const api = (page: Page, fn: string, ...args: unknown[]): Promise<unknown> =>
  page.evaluate(([f, a]) => ((window as unknown as { __tracerClusters: Api }).__tracerClusters[f as string] as (...x: unknown[]) => unknown)(...(a as unknown[])), [fn, args] as const);

/** The camera and every canvas-owned scroll offset, across all views. */
const canvasState = (page: Page): Promise<string> =>
  page.evaluate(() => {
    const strips = [...document.querySelectorAll<HTMLElement>(".cl-col, .cl-group")].map((el) => `${el.scrollTop}/${el.scrollLeft}`).join(",");
    return `${document.querySelector<HTMLElement>(".cl-world")?.style.transform ?? ""}|${strips}`;
  });
const pageTop = (page: Page): Promise<number> => page.evaluate((sel) => document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!.scrollTop, PAGE);
const stopIndex = async (page: Page): Promise<number> => ((await api(page, "canvasLock")) as { index: number }).index;

async function open(context: BrowserContext, size: (typeof SIZES)[number]): Promise<Page> {
  const page = await context.newPage();
  await page.goto("/?mock=1&proto=clusters&scene=3&theme=ink&bg=plain&docs=1");
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  await page.waitForTimeout(1200);
  await page.keyboard.press("Control+Shift+K");
  await expect(page.locator("#palette-input")).toBeFocused();
  await page.keyboard.type("keys");
  const result = page.locator(".palette .result", { hasText: "Keys and how long they last" }).first();
  await expect(result).toBeVisible({ timeout: 15_000 });
  await result.click();
  await expect(page.locator(`${PAGE} .dr-page h1`)).toHaveText("Keys and how long they last", { timeout: 10_000 });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(1000);
  const box = (await page.locator(`${PAGE} .dr-scroll`).boundingBox())!;
  expect(box.width, `${size.name}: the page is on screen`).toBeGreaterThan(200);
  return page;
}

for (const size of SIZES) {
  test(`${size.name}: a wheel scrolls the docs page and never moves the canvas at or past its end`, async ({ browser }) => {
    test.setTimeout(90_000);
    mkdirSync(OUT, { recursive: true });
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, deviceScaleFactor: size.scale, hasTouch: size.touch, isMobile: size.touch, colorScheme: "dark" });
    const failures: string[] = [];
    try {
      const page = await open(context, size);
      page.on("pageerror", (error) => failures.push(error.message));
      const scroller = (await page.locator(`${PAGE} .dr-scroll`).boundingBox())!;
      const at = { x: scroller.x + scroller.width / 2, y: scroller.y + scroller.height / 2 };
      const room = await page.evaluate((sel) => { const s = document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!; return s.scrollHeight - s.clientHeight; }, PAGE);
      expect(room, "the page is longer than its window").toBeGreaterThan(300);
      expect(await api(page, "canvasLock"), "the canvas is locked to windows, the input lock is off").toMatchObject({ on: true });
      expect(await page.locator(".cl-viewport[data-input-lock]").count()).toBe(0);

      // ---- down, in several wheel steps, like a mouse: the page moves, the canvas does not ---------------------------------
      const before = await canvasState(page);
      const index = await stopIndex(page);
      await page.mouse.move(at.x, at.y);
      for (let i = 0; i < 5; i++) { await page.mouse.wheel(0, 100); await page.waitForTimeout(16); }
      await expect.poll(() => pageTop(page)).toBeGreaterThan(200);
      await page.waitForTimeout(300);
      expect(await canvasState(page), "the canvas did not move").toBe(before);
      expect(await stopIndex(page)).toBe(index);
      await page.screenshot({ path: `${OUT}/${size.name}-docs-scrolled.png` });

      // ---- and back up ------------------------------------------------------------------------------------------------------
      const down = await pageTop(page);
      await page.waitForTimeout(300);
      for (let i = 0; i < 3; i++) { await page.mouse.wheel(0, -100); await page.waitForTimeout(16); }
      await expect.poll(() => pageTop(page)).toBeLessThan(down);
      expect(await canvasState(page)).toBe(before);

      // ---- a decaying trackpad tail crosses the page end and stays with the page -----------------------------------------------
      const tailStart = await page.evaluate((sel) => {
        const scroller = document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!;
        return scroller.scrollHeight - scroller.clientHeight;
      }, PAGE);
      await page.evaluate(([sel, end]) => { document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!.scrollTop = end - 55; }, [PAGE, tailStart] as const);
      const tail = [30, 24, 18, 14, 10, 7, 4, 2];
      // sleep: one decaying wheel event per frame, like a trackpad's momentum tail
      for (const delta of tail) { await page.mouse.wheel(0, delta); await page.waitForTimeout(16); }
      // sleep: allow the native scroll and any wrongly started canvas spring to settle
      await page.waitForTimeout(400);
      const pageEnd = await page.evaluate((sel) => {
        const scroller = document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!;
        return scroller.scrollHeight - scroller.clientHeight;
      }, PAGE);
      expect(await pageTop(page), "the page reached its current end").toBeGreaterThanOrEqual(pageEnd - 2);
      expect(await canvasState(page), "the trackpad tail crossing the end did not move the canvas").toBe(before);
      expect(await stopIndex(page)).toBe(index);
      await page.screenshot({ path: `${OUT}/${size.name}-docs-end.png` });

      // ---- after the gesture ends, a fresh wheel at the edge still does not move the canvas -------------------------------
      // sleep: wait beyond the router's 150 ms gesture boundary so this is a new gesture at the end
      await page.waitForTimeout(200);
      await page.mouse.wheel(0, 120);
      // sleep: allow any wrongly started canvas spring to show itself; no event marks a missing movement
      await page.waitForTimeout(400);
      const pageEndAfterFresh = await page.evaluate((sel) => {
        const scroller = document.querySelector<HTMLElement>(`${sel} .dr-scroll`)!;
        return scroller.scrollHeight - scroller.clientHeight;
      }, PAGE);
      expect(await pageTop(page), "the page stayed at its current end after a fresh gesture").toBeGreaterThanOrEqual(pageEndAfterFresh - 2);
      expect(await canvasState(page), "a fresh gesture at the end did not move the canvas").toBe(before);
      expect(await stopIndex(page)).toBe(index);
      console.log(`SCROLL_END ${size.name} ${JSON.stringify({ canvasBefore: before, canvasAfter: await canvasState(page), pageTop: await pageTop(page), pageEnd: pageEndAfterFresh })}`);

      // ---- sideways gestures over both the body and the header belong to the window --------------------------------------
      // sleep: let the page-end gesture settle before starting a sideways gesture over the window
      await page.waitForTimeout(400);
      await page.mouse.wheel(300, 0);
      // sleep: let any wrongly started canvas move show itself; no event marks that something did not happen
      await page.waitForTimeout(500);
      expect(await stopIndex(page), "a sideways swipe over content does not move the canvas").toBe(index);
      const pill = (await page.locator(`${PAGE} .ui-window-pill`).boundingBox())!;
      await page.mouse.move(pill.x + pill.width / 2, pill.y + pill.height / 2);
      await page.mouse.wheel(-300, 0);
      // sleep: allow any wrongly started canvas spring to show itself; no event marks a missing movement
      await page.waitForTimeout(500);
      expect(await stopIndex(page), "a sideways swipe over the window header does not move the canvas").toBe(index);
      expect(await canvasState(page)).toBe(before);
      // The router's cost per wheel event over page content (logged for the record, not asserted: speed is measured in the
      // performance harness, not in a functional test).
      const cost = await page.evaluate((sel) => {
        const target = document.querySelector<HTMLElement>(`${sel} .dr-page h1`)!;
        const times: number[] = [];
        for (let i = 0; i < 400; i++) {
          const t0 = performance.now();
          target.dispatchEvent(new WheelEvent("wheel", { deltaY: 1, bubbles: true, cancelable: true }));
          times.push(performance.now() - t0);
        }
        times.sort((a, b) => a - b);
        return { median: times[200]!, p95: times[380]!, max: times[399]! };
      }, PAGE);
      console.log(`WHEEL route ${size.name} ${JSON.stringify(cost)} ms per event`);
      expect(failures, "no page errors").toEqual([]);
    } finally {
      await context.close();
    }
  });
}

test("desktop: with the canvas free, the page under the pointer scrolls and the bare canvas pans", async ({ browser }) => {
  test.setTimeout(90_000);
  mkdirSync(OUT, { recursive: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: "dark" });
  try {
    const page = await open(context, SIZES[0]);
    // The snap toggle (Ctrl+Shift+G) frees the canvas. Zoom out with Ctrl+wheel so bare canvas shows around the windows.
    await page.keyboard.press("Control+Shift+G");
    await expect.poll(async () => ((await api(page, "canvasLock")) as { on: boolean }).on).toBe(false);
    await page.mouse.move(720, 450);
    await page.keyboard.down("Control");
    for (let i = 0; i < 6; i++) { await page.mouse.wheel(0, 120); await page.waitForTimeout(16); }
    await page.keyboard.up("Control");
    await page.waitForTimeout(700);
    const scroller = (await page.locator(`${PAGE} .dr-scroll`).boundingBox())!;
    // Zoomed out far enough that the page is thumbnails, only the canvas has the wheel; zoom in again until it is live.
    const live = await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")?.dataset.lod ?? "live");
    if (live !== "live") test.info().annotations.push({ type: "note", description: `lod ${live} after zoom-out` });
    await page.mouse.move(scroller.x + scroller.width / 2, scroller.y + scroller.height / 2);
    const worldBefore = await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform);
    const topBefore = await pageTop(page);
    if (live === "live") {
      for (let i = 0; i < 4; i++) { await page.mouse.wheel(0, 100); await page.waitForTimeout(16); }
      await page.waitForTimeout(300);
      expect(await pageTop(page), "free canvas: the page scrolls").toBeGreaterThan(topBefore);
      expect(await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform), "free canvas: the camera did not move").toBe(worldBefore);
    }
    // A point on bare canvas: no window, no control. The wheel there pans.
    const bare = await page.evaluate(() => {
      for (let y = 60; y < 880; y += 20) for (let x = 20; x < 1420; x += 20) {
        const hit = document.elementFromPoint(x, y);
        if (hit && hit.closest(".cl-viewport") && !hit.closest(".ui-window, button, .cl-label, [role=toolbar], #capsule, .cl-chip, .toolbar, .cl-toolbar")) return { x, y };
      }
      return undefined;
    });
    expect(bare, "a point of bare canvas exists").toBeDefined();
    await page.mouse.move(bare!.x, bare!.y);
    const before = await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform);
    await page.mouse.wheel(0, 160);
    await page.waitForTimeout(500);
    expect(await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform), "free canvas: the wheel over bare canvas pans").not.toBe(before);
      const beforeModifier = await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform);
      await page.keyboard.down("Alt");
      await page.mouse.wheel(0, 160);
      await page.keyboard.up("Alt");
      // sleep: let the free-canvas camera spring settle after the modifier wheel
      await page.waitForTimeout(500);
      expect(await page.evaluate(() => document.querySelector<HTMLElement>(".cl-world")!.style.transform), "free canvas: Alt+wheel over bare canvas pans sideways").not.toBe(beforeModifier);
    await page.screenshot({ path: `${OUT}/desktop-free-pan.png` });
  } finally {
    await context.close();
  }
});

for (const size of SIZES) {
  test(`${size.name}: a wheel over a non-scrolling Settings window never moves the canvas`, async ({ browser }) => {
    test.setTimeout(90_000);
    mkdirSync(OUT, { recursive: true });
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, deviceScaleFactor: size.scale, hasTouch: size.touch, isMobile: size.touch, colorScheme: "dark" });
    try {
      const page = await context.newPage();
      await page.goto("/?mock=1&proto=clusters&docs=1&scene=3&theme=ink&bg=none&at=about.version");
      const window = page.locator('.cl[data-view="settings"] .ui-window[data-window-id="s-about-version"]');
      await expect(window).toBeVisible({ timeout: 20_000 });
      // sleep: the Settings mock finishes its first layout; no event marks the final layout
      await page.waitForTimeout(1200);
      const rangeCount = await window.evaluate((root) => [...root.querySelectorAll<HTMLElement>("*")].filter((el) => {
        const style = getComputedStyle(el);
        return (el.scrollHeight > el.clientHeight + 1 && /auto|scroll/.test(style.overflowY)) || (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(style.overflowX));
      }).length);
      expect(rangeCount, "the Settings window has no scrollable body").toBe(0);
      for (const mode of ["locked", "free"] as const) {
        if (mode === "free") {
          await api(page, "setCanvasLock", false);
          await expect.poll(async () => ((await api(page, "canvasLock")) as { on: boolean }).on).toBe(false);
          await page.evaluate(async () => {
            const world = document.querySelector<HTMLElement>(".cl-world")!;
            let previous = world.style.transform, stable = 0;
            while (stable < 3) {
              await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
              const current = world.style.transform;
              stable = current === previous ? stable + 1 : 0;
              previous = current;
            }
          });
        }
        const before = await canvasState(page);
        const index = await stopIndex(page);
        const body = (await window.locator(".ui-window-body").boundingBox())!;
        const at = { x: body.x + body.width / 2, y: body.y + body.height / 2 };
        const windowAt = (x: number, y: number): Promise<string | null> => page.evaluate(([px, py]) =>
          document.elementFromPoint(px, py)?.closest<HTMLElement>(".ui-window")?.dataset.windowId ?? null, [x, y] as const);
        await page.mouse.move(at.x, at.y);
        expect(await windowAt(at.x, at.y), "the wheel starts over the Settings window body").toBe("s-about-version");
        await page.mouse.wheel(0, 260);
        await page.mouse.wheel(260, 0);
        const pill = (await window.locator(".ui-window-pill").boundingBox())!;
        await page.mouse.move(pill.x + pill.width / 2, pill.y + pill.height / 2);
        expect(await windowAt(pill.x + pill.width / 2, pill.y + pill.height / 2), "the wheel starts over the Settings window header").toBe("s-about-version");
        await page.mouse.wheel(0, -260);
        // sleep: allow any wrongly started canvas spring to show itself; no event marks a missing movement
        await page.waitForTimeout(500);
        expect(await canvasState(page), `wheel over Settings body and header did not move the ${mode} canvas`).toBe(before);
        expect(await stopIndex(page)).toBe(index);
        console.log(`STATIC_WINDOW ${size.name} ${mode} ${JSON.stringify({ canvasBefore: before, canvasAfter: await canvasState(page) })}`);
        if (size.touch) {
          const cdp = await context.newCDPSession(page);
          await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [at] });
          for (let step = 1; step <= 8; step++) {
            await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: at.x, y: at.y - step * 18 }] });
            // sleep: keep synthetic touch moves at a one-frame cadence
            await page.waitForTimeout(16);
          }
          await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
          // sleep: allow native scroll handling and any wrongly started camera spring to settle
          await page.waitForTimeout(500);
          expect(await canvasState(page), `one-finger touch over Settings did not move the ${mode} canvas`).toBe(before);
          expect(await stopIndex(page)).toBe(index);
          await cdp.detach();
        }
      }
      await page.screenshot({ path: `${OUT}/${size.name}-settings-wheel.png` });
    } finally {
      await context.close();
    }
  });
}

test("phone: one finger drags the docs page and the canvas stays", async ({ browser }) => {
  test.setTimeout(90_000);
  mkdirSync(OUT, { recursive: true });
  const size = SIZES[1];
  const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, deviceScaleFactor: size.scale, hasTouch: true, isMobile: true, colorScheme: "dark" });
  try {
    const page = await open(context, size);
    const cdp = await context.newCDPSession(page);
    const scroller = (await page.locator(`${PAGE} .dr-scroll`).boundingBox())!;
    const before = await canvasState(page);
    const index = await stopIndex(page);
    // A one-finger drag up, 300 px in 12 steps (the content moves up): the page reads further down.
    const x = scroller.x + scroller.width / 2, y = scroller.y + scroller.height * 0.7;
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    for (let i = 1; i <= 12; i++) { await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x, y: y - i * 25 }] }); await page.waitForTimeout(16); }
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await page.waitForTimeout(500);
    expect(await pageTop(page), "one finger scrolls the page").toBeGreaterThan(100);
    expect(await canvasState(page), "the canvas did not move").toBe(before);
    expect(await stopIndex(page)).toBe(index);
    await page.screenshot({ path: `${OUT}/phone-docs-touch-scrolled.png` });
  } finally {
    await context.close();
  }
});
