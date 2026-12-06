// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Holds two movements of the shell to the mockup (#691). The Quick Terminal's dock key, the default one or the person's own,
 * docks in the same frame (D432). The steps of Add rule slide in the direction of travel.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell on Mesh with a Quick Terminal on screen. `binding` replaces the dock's key, as Settings stores it. */
async function openCard(page: Page, binding?: { code: string; key: string; mod: true; shift: true }): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
  await page.addInitScript((combo) => {
    localStorage.setItem("tracer.app-shell", "on");
    localStorage.setItem("infraternal.quick-terminal", "1");
    if (combo) localStorage.setItem("tracer.shortcuts", JSON.stringify({ "dock-follow-terminal": combo }));
  }, binding);
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh");
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(1, { timeout: 15_000 });
  await expect(page.locator(".sh-root .ui-grouped-row:visible").first()).toBeVisible();
  // The search lists the hosts that were known when it opened, so it is opened again until the host has arrived.
  const row = page.locator("#palette .result", { hasText: "on test-host" }).first();
  await expect(async () => {
    await page.keyboard.press("Escape");
    await page.keyboard.press("Control+Shift+KeyK");
    await page.locator("#palette-input").fill("on test-host", { timeout: 2000 });
    await expect(row).toBeVisible({ timeout: 2000 });
  }).toPass();
  await row.click();
  await expect(page.locator(".ui-follow-panel")).toBeVisible();
  await expect(page.locator(".ui-follow-ghost")).toHaveCount(0);
}

/** Presses `key` and returns how many frames, counted from the key, still showed the card. */
async function framesAfter(page: Page, key: string, code: string): Promise<number> {
  await page.evaluate((code) => {
    const state = window as unknown as { shown: number; done: boolean };
    state.shown = 0; state.done = false;
    window.addEventListener("keydown", (event) => {
      if (event.code !== code) return;
      let left = 30;
      const look = (): void => {
        if (document.querySelector(".ui-follow-panel")?.checkVisibility({ opacityProperty: true, visibilityProperty: true })) state.shown++;
        if (--left) requestAnimationFrame(look); else state.done = true;
      };
      requestAnimationFrame(look);
    }, { capture: true });
  }, code);
  await page.keyboard.press(key);
  await page.waitForFunction(() => (window as unknown as { done: boolean }).done);
  return page.evaluate(() => (window as unknown as { shown: number }).shown);
}

test("the dock key docks the Quick Terminal in one frame", async ({ page }) => {
  await openCard(page);
  expect(await framesAfter(page, "Control+Shift+Backquote", "Backquote")).toBe(0);
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(2);
});

test("a rebound dock key works at once and the old key does nothing", async ({ page }) => {
  await openCard(page, { code: "KeyY", key: "y", mod: true, shift: true });
  await page.keyboard.press("Control+Shift+Backquote");
  await expect(page.locator(".ui-follow-panel")).toBeVisible();
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(1);
  expect(await framesAfter(page, "Control+Shift+KeyY", "KeyY")).toBe(0);
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(2);
});

test("the Add rule steps slide in the direction of travel and leave one pane", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [], rules: true } });
  await page.addInitScript(() => {
    localStorage.setItem("tracer.app-shell", "on");
    // Keeps where each arriving pane starts. The panes are gone before a test could look.
    const seen: number[] = [];
    (window as unknown as { seen: number[] }).seen = seen;
    document.addEventListener("DOMContentLoaded", () => new MutationObserver((records) => {
      for (const { target } of records) {
        const pane = target as HTMLElement;
        const x = Number(/translate3d\((-?[\d.]+)px/.exec(pane.style.transform)?.[1] ?? 0);
        if (pane.matches(".ui-pane:not(.is-leaving)") && x) seen.push(x);
      }
    }).observe(document.body, { subtree: true, attributeFilter: ["style"] }));
  });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh/access-rules/add/who");
  await page.locator(".sh-step-pane .ui-grouped-row", { hasText: "build-01" }).first().click();
  const seen = (): Promise<number[]> => page.evaluate(() => (window as unknown as { seen: number[] }).seen.splice(0));
  await seen();
  await page.locator(".sh-step-pane").getByRole("button", { name: "Continue" }).click();
  await expect(page.locator('.sh-step-pill[aria-current="step"]')).toHaveText("Action");
  await expect(page.locator(".sh-step-pane")).toHaveCount(1);
  const forward = await seen();
  expect(forward.length, "the pane moved").toBeGreaterThan(0);
  expect(Math.min(...forward), "forward comes in from the right").toBeGreaterThan(0);
  await page.locator(".sh-step-pane").getByRole("button", { name: "Back" }).click();
  await expect(page.locator('.sh-step-pill[aria-current="step"]')).toHaveText("Who");
  await expect(page.locator(".sh-step-pane")).toHaveCount(1);
  expect(Math.max(...await seen()), "back comes in from the left").toBeLessThan(0);
  await expect(page.locator(".sh-step-pane")).toHaveCSS("transform", "none");
});
