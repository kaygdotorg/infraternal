// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises the production phone card with touch, live terminal input and iOS-style viewport changes. */
import { devices, expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** The portrait CSS viewport used for the owner's comparison on #611. */
const SIZE = { width: 393, height: 852 };
/** Simulated viewport updates are confined to the browser test. No keyboard markup is added to the app. */
type ViewportTestWindow = Window & { setPhoneViewport(shrink: number, offset: number): void };
/** Captures go outside the source tree and are opt-in for interactive review runs. */
const CAPTURE = process.env.J1362_CAPTURES;

/** Finds a single native button regardless of the text the card has room to show. */
const action = (page: Page, name: string) => page.locator(`[data-context-action="${name}"]`);

/** Feeds the page the visual-only resizes and scroll offset Safari reports for its on-screen keyboard. */
async function mockViewport(page: Page): Promise<void> {
  await page.addInitScript(() => {
    let shrink = 0;
    let offset = 0;
    const viewport = visualViewport!;
    Object.defineProperties(viewport, {
      height: { get: () => innerHeight - shrink },
      offsetTop: { get: () => offset },
    });
    (window as unknown as ViewportTestWindow).setPhoneViewport = (nextShrink, nextOffset) => {
      shrink = nextShrink;
      offset = nextOffset;
      viewport.dispatchEvent(new Event("resize"));
      viewport.dispatchEvent(new Event("scroll"));
    };
  });
}

/** Measures the rendered card and the actual viewport values consumed by the layout each frame. */
const geometry = (page: Page) => page.evaluate(() => {
  const bar = document.querySelector("#keybar")!.getBoundingClientRect();
  const pane = document.querySelector(".cl-viewport")!.getBoundingClientRect();
  const viewport = visualViewport!;
  return { height: bar.height, bottom: bar.bottom, paneTop: pane.top, paneWidth: pane.width, visualBottom: viewport.offsetTop + viewport.height };
});

/** Saves only the signed-in canvas and its public fixture content. */
const capture = (page: Page, theme: string, state: string) => CAPTURE
  ? page.screenshot({ path: tracerEvidencePath("j1362", `${theme}-${state}.png`) }) : Promise.resolve();

for (const theme of ["ink", "paper"]) {
  test(`option C touch actions and viewport geometry in ${theme}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: SIZE, isMobile: true, hasTouch: true, deviceScaleFactor: 3 });
    try {
      const page = await context.newPage();
      await mockViewport(page);
      await page.request.post("/__mock/reset", { maxRetries: 1 });
      await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}&bg=none`);
      const windows = page.locator("[data-view='console'] .ui-window");
      const input = windows.first().locator("textarea");
      await expect(action(page, "host")).toBeVisible();
      await expect(input).toBeAttached();
      await expect.poll(() => page.evaluate(() => window.__tracerProductTestDouble?.isConnected())).toBe(true);
      await expect(page.locator(".top")).toBeHidden();
      const down = await geometry(page);
      expect(down.height).toBeCloseTo(91, 0);
      expect(down.visualBottom - down.bottom).toBeGreaterThanOrEqual(8);

      const sizes = await page.locator("#keybar button[data-context-action]:visible").evaluateAll((buttons) => buttons.map((b) => {
        const box = b.getBoundingClientRect();
        return { action: (b as HTMLElement).dataset.contextAction, width: box.width, height: box.height };
      }));
      expect(sizes.length).toBeGreaterThanOrEqual(8);
      for (const size of sizes) expect(Math.min(size.width, size.height), size.action).toBeGreaterThanOrEqual(44);
      await capture(page, theme, "console");

      await action(page, "host").locator(".ui-window-host").tap();
      await expect(page.locator(".canvas-popover")).toBeVisible();
      await action(page, "host").locator(".ui-window-host").tap();
      await expect(page.locator(".canvas-popover")).toBeHidden();

      await action(page, "keyboard").tap();
      await expect(input).toBeFocused();
      await page.evaluate(async () => {
        for (const shrink of [132, 195, 264, 302]) {
          (window as unknown as ViewportTestWindow).setPhoneViewport(shrink, 24);
          await new Promise(requestAnimationFrame);
        }
      });
      await expect(action(page, "hide-keyboard")).toBeVisible();
      const up = await geometry(page);
      expect(up.height).toBeCloseTo(46, 0);
      expect(up.bottom).toBeCloseTo(up.visualBottom, 0);
      expect(up.paneWidth).toBeCloseTo(down.paneWidth, 0);
      expect(up.paneTop - down.paneTop).toBeCloseTo(24, 0);
      await expect(action(page, "close")).toBeHidden();
      await expect(action(page, "settings")).toBeHidden();
      await capture(page, theme, "keyboard");

      await action(page, "keyboard-fullscreen").tap();
      await expect(action(page, "keyboard-fullscreen")).toHaveAttribute("aria-pressed", "true");
      await expect(input).toBeFocused();
      const expanded = await windows.first().boundingBox();
      expect(expanded?.width).toBeCloseTo(up.paneWidth, 0);
      await action(page, "keyboard-fullscreen").tap();
      await expect(windows.first()).not.toHaveAttribute("data-phone-expanded");
      await action(page, "hide-keyboard").tap();
      await expect(input).not.toBeFocused();
      await page.evaluate(() => (window as unknown as ViewportTestWindow).setPhoneViewport(0, 0));
      await expect(action(page, "close")).toBeVisible();
      await action(page, "keyboard").tap();
      await page.evaluate(() => (window as unknown as ViewportTestWindow).setPhoneViewport(302, 0));
      await action(page, "keyboard-split").tap();
      await expect(windows).toHaveCount(2);
      await page.evaluate(() => (window as unknown as ViewportTestWindow).setPhoneViewport(0, 0));

      await action(page, "console").tap();
      await expect(action(page, "arrange")).toBeVisible();
      await action(page, "add").tap();
      // A deployment with several admitted hosts opens its normal shell picker.
      if (await windows.count() === 2) {
        const palette = page.getByRole("dialog", { name: "Go to anything" });
        await expect(palette.or(windows.nth(2))).toBeVisible();
        if (await palette.isVisible()) await palette.getByRole("option").first().tap();
      }
      await expect(windows).toHaveCount(3);
      await action(page, "console").tap();
      await expect(action(page, "arrange")).toBeVisible();
      await expect(page.locator(".cl-world")).not.toHaveAttribute("data-moving");
      const card = await page.locator("#keybar").boundingBox();
      const noticeBottoms = await page.locator(".terminal-screen > .ui-toast-stack:visible").evaluateAll((stacks) =>
        stacks.map((stack) => stack.getBoundingClientRect().bottom));
      for (const bottom of noticeBottoms) expect(bottom).toBeLessThanOrEqual(card!.y);
      await capture(page, theme, "canvas");
      await action(page, "arrange").tap();
      await expect(action(page, "split")).toBeVisible();
      await action(page, "close").tap();
      await expect(windows).toHaveCount(2);

      const mesh = action(page, "mesh");
      if (await mesh.isVisible()) {
        await mesh.tap();
        await expect(mesh).toHaveAttribute("aria-current", "page");
      }
      await action(page, "settings").tap();
      await expect(action(page, "settings")).toHaveAttribute("aria-current", "page");
      await expect(action(page, "back")).toBeVisible();
      await expect(page.locator(".cl-world")).not.toHaveAttribute("data-moving");
      await capture(page, theme, "settings");
      await action(page, "back").tap();
      await expect(action(page, "console")).toHaveAttribute("aria-current", "page");

      await action(page, "search").tap();
      await expect(page.getByRole("searchbox")).toBeFocused();
      console.log(JSON.stringify({ theme, down, up, targetCount: sizes.length }));
    } finally {
      await context.close();
    }
  });
}

/** Each selected view keeps its full label beside the icons at phone widths. */
test("active phone view labels fit at 393 px and 320 px", async ({ browser }) => {
  const context = await browser.newContext({ viewport: SIZE, isMobile: true, hasTouch: true });
  try {
    const page = await context.newPage();
    await page.request.post("/__mock/reset", { maxRetries: 1 });
    await page.goto("/?mock=1&proto=product&fresh=1&theme=paper&bg=none");
    const nav = page.locator(".phone-context-nav");
    await expect(nav).toBeVisible();
    const names = await nav.locator("button").evaluateAll((buttons) => buttons.map((button) => (button as HTMLButtonElement).ariaLabel));
    expect(names).toContain("Console");
    expect(names).toContain("Settings");
    expect(names).toContain("Search and actions");

    for (const width of [393, 320]) {
      await page.setViewportSize({ width, height: SIZE.height });
      for (const id of ["console", "mesh", "settings"] as const) {
        const tab = action(page, id);
        if (!(await tab.isVisible())) continue;
        await tab.tap();
        await expect(tab).toHaveAttribute("aria-current", "page");
        await expect(tab).toHaveAttribute("data-tip-off", "");
        await expect(nav.locator('[data-tip-off]')).toHaveCount(1);
        const label = await tab.locator(".phone-context-text").evaluate((element) => {
          const text = element as HTMLElement;
          return { value: text.textContent, visibleWidth: text.clientWidth, fullWidth: text.scrollWidth };
        });
        expect(label.value, `${id} label`).toBe(id[0]!.toUpperCase() + id.slice(1));
        expect(label.fullWidth, `${id} label at ${width}px`).toBeLessThanOrEqual(label.visibleWidth + 0.5);
      }
    }
  } finally {
    await context.close();
  }
});

for (const [profile, device] of [
  ["Android Pixel 7", devices["Pixel 7"]],
  ["iPhone 15", devices["iPhone 15"]],
] as const) {
  test(`canvas toolbar search opens directly and keeps focus on ${profile}`, async ({ browser }) => {
    const context = await browser.newContext({
      ...device,
      baseURL: `http://localhost:${process.env.TRACER_TEST_PORT ?? "4621"}`,
      viewport: SIZE,
      deviceScaleFactor: 2,
    });
    try {
      await context.addInitScript(() => {
        (window as unknown as { searchKeydowns: number }).searchKeydowns = 0;
        document.addEventListener("keydown", (event) => {
          if (event.key.toLowerCase() === "k") {
            const target = window as unknown as { searchKeydowns: number };
            target.searchKeydowns += 1;
          }
        }, true);
      });
      const page = await context.newPage();
      const userAgent = await page.evaluate(() => navigator.userAgent);
      expect(userAgent).toContain(profile.startsWith("Android") ? "Android" : "iPhone");
      await page.goto("/?mock=1&proto=clusters&scene=3&theme=ink&bg=soft&look=solid");
      await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });

      // Focus a terminal, then reveal the canvas row as a person does with a downward swipe.
      await page.touchscreen.tap(200, 500);
      await expect(page.locator("#terminal-screen")).toHaveAttribute("data-row", "keys");
      const tray = (await page.locator("#keytray").boundingBox())!;
      const x = tray.x + 100;
      const y = tray.y + 12;
      const cdp = await context.newCDPSession(page);
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y, id: 0 }] });
      for (let step = 1; step <= 6; step += 1) {
        await cdp.send("Input.dispatchTouchEvent", {
          type: "touchMove",
          touchPoints: [{ x, y: y + (40 * step) / 6, id: 0 }],
        });
        // sleep: Let the browser process each synthetic touch move before the next sample.
        await page.waitForTimeout(40);
      }
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      await cdp.detach();
      await expect(page.locator("#terminal-screen")).toHaveAttribute("data-row", "canvas");

      await page.locator('#keyrow-canvas [data-cv="search"]').tap();
      await expect(page.getByRole("searchbox")).toBeFocused();
      expect(await page.evaluate(() => (window as unknown as { searchKeydowns: number }).searchKeydowns)).toBe(0);
    } finally {
      await context.close();
    }
  });
}

test("an offered Mesh view opens from the phone card in one tap", async ({ browser }) => {
  const context = await browser.newContext({ viewport: SIZE, isMobile: true, hasTouch: true });
  try {
    const page = await context.newPage();
    await page.goto("/?mock=1&proto=clusters&scene=3&contextbar=1");
    await action(page, "mesh").tap();
    await expect(action(page, "mesh")).toHaveAttribute("aria-current", "page");
    await expect(action(page, "fit")).toBeVisible();
    await action(page, "console").tap();
    await expect(action(page, "console")).toHaveAttribute("aria-current", "page");
  } finally {
    await context.close();
  }
});

test("the phone card is absent on a desktop, even at a narrow width", async ({ page }) => {
  await page.setViewportSize(SIZE);
  await page.request.post("/__mock/reset", { maxRetries: 1 });
  await page.goto("/?mock=1&proto=product&fresh=1");
  await expect(page.locator(".top")).toBeVisible();
  await expect(action(page, "console")).toHaveCount(0);
});
