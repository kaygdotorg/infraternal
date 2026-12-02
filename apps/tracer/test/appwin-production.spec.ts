/** Production-build flag and settings checks with real H264 decoding; screenshots are external review receipts [D160,D208,D262]. */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { requireFixtureH264 } from "./appwin/codec-support";

test.beforeAll(() => {
  test.skip(process.env.TRACER_DOUBLE_APPWIN !== "1", "needs the desktop source double and rendered H264 fixtures");
});
const paletteShortcut = process.platform === "darwin" ? "Meta+K" : "Control+Shift+K";
async function open(page: Page) {
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/appwin/config", { data: { reset: true, controlContract: true } });
  expect((await (await page.request.get("/__mock/appwin/state")).json()).sessions).toHaveLength(0);
  // The server double establishes the test account; the bundle takes its normal signed-in product path.
  await page.goto("/?proto=product&fresh=1&bg=none");
  await expect(page.locator(".ui-window").first()).toBeVisible();
  await page.keyboard.press(paletteShortcut);
  await expect(page.getByRole("option", { name: /Terminal › Hosts/ })).toBeVisible({ timeout: 25_000 });
  await page.keyboard.press("Escape");
}
/** Gives the machine back the way a person does: the window loses typing focus (the pill's mark is not a button). */
const letGo = (page: Page) => page.locator(".aw-stage").evaluate((el) => (el as HTMLElement).blur());
/** Enables app windows and opens the fixture through the current device's window picker. */
async function enable(page: Page, phone = false) {
  await requireFixtureH264(page);
  await page.keyboard.press(paletteShortcut);
  await page.getByRole("option", { name: /Terminal › Hosts/ }).click();
  const toggle = page.getByRole("switch", { name: /Stream app windows/ });
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await expect(toggle).toBeChecked();
  expect(await page.evaluate(() => localStorage.getItem("infraternal.app-windows"))).toBe("1");
  if (phone) {
    const consoleTab = page.locator('[data-context-action="console"]');
    const add = page.getByRole("button", { name: "Add window", exact: true });
    await consoleTab.tap();
    await expect(consoleTab).toHaveAttribute("aria-current", "page");
    // Console can land on the focused terminal. Tap it again to show its Canvas controls.
    if (!(await add.isVisible())) await consoleTab.tap();
    await add.tap();
  } else {
    await page.getByRole("button", { name: "New window", exact: true }).click();
  }
  await page.getByRole("option", { name: /Editor, stream\.ts/ }).click();
  await expect(page.locator(".aw-stage")).toHaveAttribute("data-picture", "live", { timeout: 20_000 });
}

test("the default setting keeps New window opening shells", async ({ page }) => {
  await open(page);
  expect(await page.evaluate(() => localStorage.getItem("infraternal.app-windows"))).not.toBe("1");
  await page.getByRole("button", { name: "New window", exact: true }).click();
  await expect(page.locator('.ui-window[data-kind="terminal"]')).toHaveCount(2);
  await expect(page.locator(".aw-pop")).toHaveCount(0);
});

test("the production setting enables viewing, control and releasing its native lease", async ({ page }) => {
  await open(page);
  await enable(page);
  await expect(page.locator(".aw-pillmark")).toHaveCount(0);
  await page.screenshot({ path: tracerEvidencePath("production-app-viewing.png") });
  await page.locator(".aw-stage").click();
  await expect(page.locator(".aw-pillmark")).toHaveAttribute("data-tip", "Controlled from infraternal");
  await page.screenshot({ path: tracerEvidencePath("production-app-control.png") });
  await letGo(page);
  await expect.poll(async () => (await (await page.request.get("/__mock/appwin/state")).json()).sessions[0]?.controller).toBe(false);
  await expect(page.locator(".aw-stage")).toHaveAttribute("data-picture", "live");
});

test("reopening during the closing animation creates a different live window", async ({ page }) => {
  await open(page);
  await enable(page);
  const card = page.locator('.ui-window[data-kind="app"]');
  const previous = await card.getAttribute("data-window-id");
  expect(previous).toBeTruthy();
  // Hold the exit spring while selecting, so host load cannot let the old
  // record disappear before this regression exercises target reuse.
  await page.clock.install();
  await page.clock.pauseAt(Date.now() + 100);
  try {
    await card.evaluate((node) => {
      (node.querySelector('[data-action="close"]') as HTMLButtonElement).click();
      (document.querySelector('button[aria-label="New window"]') as HTMLButtonElement).click();
    });
    const option = page.getByRole("option", { name: /Editor, stream\.ts/ });
    await expect.poll(() => option.count()).toBe(1);
    await option.evaluate((node) => (node as HTMLElement).click());
    await expect(page.locator(`.ui-window[data-window-id="${previous}"]`)).toHaveCount(1);
  } finally {
    await page.clock.resume();
  }
  const replacement = page.locator(`.ui-window[data-kind="app"]:not([data-window-id="${previous}"])`);
  await expect(replacement.locator(".aw-stage")).toHaveAttribute("data-picture", "live", { timeout: 20_000 });
  await expect(page.locator(`.ui-window[data-window-id="${previous}"]`)).toHaveCount(0);
  await expect(replacement).toHaveCount(1);
});

test.describe("phone production surface", () => {
  test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  test("the same setting and picker open a live window", async ({ page }) => {
    await open(page);
    await enable(page, true);
    await page.screenshot({ path: tracerEvidencePath("production-app-phone.png") });
  });
});

test("real app icons stay centered in picker rows and the window pill", async ({ page }) => {
  test.setTimeout(120_000);
  await open(page);
  await enable(page);

  await page.getByRole("button", { name: "New window", exact: true }).click();
  const row = page.locator(".aw-row").filter({ hasText: "Editor" }).first();
  const pickerIcon = row.locator(".aw-app-icon");
  await expect(pickerIcon).toBeVisible();
  await expect(pickerIcon).toHaveJSProperty("naturalWidth", 1);
  await expect(pickerIcon).toHaveAttribute("src", /^blob:/);
  const labelEdges = await page.locator(".aw-row .aw-name").evaluateAll((labels) => labels.map((label) => label.getBoundingClientRect().left));
  expect(Math.max(...labelEdges) - Math.min(...labelEdges)).toBeLessThanOrEqual(0.5);
  const rowCenter = await row.evaluate((element) => {
    const icon = element.querySelector(".aw-app-icon")!.getBoundingClientRect();
    const label = element.querySelector(".aw-name")!.getBoundingClientRect();
    return Math.abs((icon.top + icon.height / 2) - (label.top + label.height / 2));
  });
  expect(rowCenter).toBeLessThanOrEqual(0.5);
  await page.screenshot({ path: tracerEvidencePath("production-app-icon-picker.png") });
  await page.keyboard.press("Escape");

  const card = page.locator('.ui-window[data-kind="app"]');
  const pillIcon = card.locator(".ui-window-mark > img");
  await expect(pillIcon).toBeVisible();
  await expect(pillIcon).toHaveJSProperty("naturalWidth", 1);
  await expect(pillIcon).toHaveAttribute("src", /^blob:/);
  const pillCenter = await card.evaluate((element) => {
    const icon = element.querySelector(".ui-window-mark")!.getBoundingClientRect();
    const label = element.querySelector(".ui-window-host")!.getBoundingClientRect();
    return Math.abs((icon.top + icon.height / 2) - (label.top + label.height / 2));
  });
  expect(pillCenter).toBeLessThanOrEqual(0.5);
  await page.screenshot({ path: tracerEvidencePath("production-app-icon-pill.png") });
});

test("turning the production setting off retires existing windows and source sessions", async ({ page }) => {
  test.setTimeout(60_000);
  await open(page);
  await enable(page);
  await page.keyboard.press(paletteShortcut);
  await page.getByRole("option", { name: /Terminal › Hosts/ }).click();
  await page.getByRole("switch", { name: /Stream app windows/ }).click();
  expect(await page.evaluate(() => localStorage.getItem("infraternal.app-windows"))).toBe("0");
  await expect(page.locator('.ui-window[data-kind="app"], .ui-window[data-kind="screen"]')).toHaveCount(0);
  await expect.poll(async () => (await (await page.request.get("/__mock/appwin/state")).json()).sessions.length).toBe(0);
  // Re-enable must create a fresh binding, rather than focus the disposed one.
  await enable(page);
  await expect(page.locator('.ui-window[data-kind="app"]')).toHaveCount(1);
  await expect.poll(async () => (await (await page.request.get("/__mock/appwin/state")).json()).sessions.length).toBe(1);
});
