/**
 * Canvas actions apply in the order the person sent them (#775), on a desktop and on a phone. A Settings action looks up its
 * target before it moves the camera; a view action does not wait. The spec sends a Settings action and then "Go to Console" in
 * one task, so the view action always applies first and the Settings lookup finishes after it. Before the fix the older
 * Settings action then moved the camera back to Settings. The order is fixed by the page's own task queue, not by timing: the
 * action and lookup chunks are loaded first, so the lookup resolves in microtasks and has finished when the next task runs.
 */
import { expect, test } from "playwright/test";

/** The preview with the test double, on the Console scene, so a Settings window and a Console window both exist. */
const URL = "/?mock=1&proto=clusters&docs=1&scene=3&theme=ink&bg=none";

/** The part of the preview probe this spec reads. */
interface Probe { canvasLock(): { view: string } }
/** The view the camera is on now. */
const view = (page: import("playwright/test").Page): Promise<string> =>
  page.evaluate(() => (window as unknown as { __tracerClusters: Probe }).__tracerClusters.canvasLock().view);
/** The id of the active Settings window, if any. */
const activeSettings = (page: import("playwright/test").Page): Promise<string | undefined> =>
  page.evaluate(() => document.querySelector<HTMLElement>('.cl[data-view="settings"] .ui-window[data-active]')?.dataset.windowId);

for (const [name, viewport, scale, mobile] of [
  ["desktop", { width: 1440, height: 900 }, 2, false],
  ["phone", { width: 393, height: 852 }, 3, true],
] as const) {
  test(`a view action sent after a Settings action is not overridden by it: ${name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(mobile ? { hasTouch: true, isMobile: true } : {}) });
    const page = await context.newPage();
    await page.goto(URL);
    await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
    // Warm the action and lookup chunks with one Settings action, and wait until it has arrived.
    await page.evaluate(() => window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action: "canvas:settings:appearance", source: "keyboard" } })));
    // The camera's view turns to Settings only after the lookup has run, so this also means the lookup chunk is loaded.
    await expect.poll(() => view(page), { timeout: 15_000 }).toBe("settings");
    // Both actions in one task; then one more task and two frames, by which time every lookup has finished.
    const after = await page.evaluate(async () => {
      const send = (action: string): void => { window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action, source: "keyboard" } })); };
      send("canvas:settings:machines.updates");
      send("canvas:view:console");
      await new Promise((resolve) => setTimeout(resolve, 0));
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      return (window as unknown as { __tracerClusters: Probe }).__tracerClusters.canvasLock().view;
    });
    expect(after, "the newer action (Go to Console) wins").toBe("console");
    expect(await activeSettings(page), "the older Settings action did not apply").not.toBe("s-machines-updates");
    await expect(page.locator(".cl-world")).not.toHaveAttribute("data-moving", { timeout: 10_000 });
    expect(await view(page)).toBe("console");
    await context.close();
  });
}
