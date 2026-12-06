/**
 * A Settings window opened from the palette is shown and active even when the Settings view is rebuilt while the camera
 * flies to it (#580, J1916). On a real server the view is rebuilt when a window appears after the server answers (the
 * Updates window, `settings-rows/rebuild.ts`), often in the first seconds after sign-in. Before the fix the flight kept
 * reading the removed view, landed on the first Settings window, and the opened window stayed parked off screen with
 * no active window: the press showed nothing and the window's buttons could not be reached.
 */
import { expect, test } from "playwright/test";

/** Desktop and phone viewports. */
const sizes = [
  { name: "desktop", width: 1440, height: 900, touch: false, dpr: 2 },
  { name: "phone", width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** The Apps settings window: it sits in the third row of the Settings view, away from the first window. */
const window_ = '.ui-window[data-window-id="s-you-apps"]';

/** The test-double probe calls this spec uses (`canvas/mock/index.ts`). */
interface Probe { openSettings(section: string): void; rebuildSettings(): void; activeWindow(): string | undefined }

for (const size of sizes) {
  test(`a Settings window rebuilt during its flight is shown and active at ${size.name}`, async ({ browser }) => {
    test.setTimeout(60_000);
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, hasTouch: size.touch, isMobile: size.touch, deviceScaleFactor: size.dpr });
    const page = await context.newPage();
    try {
      // The test double keeps the saved layout between runs; a fresh one starts the camera away from the Apps window.
      await page.request.post("/__mock/reset");
      await page.goto("/?mock=1&proto=clusters&scene=3&theme=ink&bg=none&sessions=0");
      await page.waitForFunction(() => Boolean((window as unknown as { __tracerClusters?: unknown }).__tracerClusters));
      // The canvas is ready and still: the Apps window has drawn its keys and no flight from the start is under way.
      await expect(page.locator(`${window_} .cl-keys-live .ui-sp-device`).first()).toBeAttached({ timeout: 20_000 });
      await expect(page.locator(".cl-world[data-moving]")).toHaveCount(0, { timeout: 10_000 });
      // The rebuild lands right after the press aimed the camera at the Apps window: a mutation observer sees the window turn
      // active (openSettings marks it, then aims the flight, in the same task) and rebuilds the view the way a window that
      // appears does. No frame timing is involved, so a slow host cannot make it land after the flight.
      await page.evaluate(async () => {
        const probe = (window as unknown as { __tracerClusters: Probe }).__tracerClusters;
        const target = document.querySelector<HTMLElement>('.ui-window[data-window-id="s-you-apps"]')!;
        const rebuilt = new Promise<void>((resolve) => {
          const watch = new MutationObserver(() => {
            if (!target.hasAttribute("data-active")) return;
            watch.disconnect();
            probe.rebuildSettings();
            resolve();
          });
          watch.observe(target, { attributes: true, attributeFilter: ["data-active"] });
        });
        probe.openSettings("you.apps");
        return rebuilt;
      });
      const win = page.locator(window_);
      // The camera arrives at the rebuilt window and comes to rest there; it is the active one and it is painted.
      await expect(win).toBeInViewport({ ratio: 0.5, timeout: 10_000 });
      await expect(page.locator(".cl-world[data-moving]")).toHaveCount(0, { timeout: 10_000 });
      await expect(win).toHaveAttribute("data-active", "");
      await expect.poll(() => page.evaluate(() => (window as unknown as { __tracerClusters: Probe }).__tracerClusters.activeWindow())).toBe("s-you-apps");
      await expect(win).toBeVisible();
      // The window's own buttons can be pressed: Revoke on a key asks in its row.
      const revoke = win.locator(".cl-keys-live .ui-sp-device").first().getByRole("button", { name: /^Revoke / });
      await revoke.click();
      await expect(win.locator(".ui-row-ask")).toBeVisible();
    } finally {
      await context.close();
    }
  });
}
