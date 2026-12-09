// SPDX-License-Identifier: AGPL-3.0-only
/**
 * On a phone a row's trailing value is the size of its label (#691, owner 2026-12-09, Q-R1: "17 px, like iOS (Recommended)").
 *
 * The shared rows put a value at the trailing end: a host's state in a grouped list (`.ui-grouped-trailing`), a fact beside its label
 * in a key-value card (`.ui-kv-value`). On a touch screen both were 15 px beside a 17 px label, so the value read as small print. Now
 * they are the label's 17 px and recede by colour alone. This spec opens the host list (Console) and a key-value page (Connection) on
 * a phone and checks the computed size of every value on screen against the body size the labels use.
 *
 * The colour is one rule for every key-value card (orchestrator, 2026-12-09, #691): the label is the text colour and the value
 * beside it the quiet row colour, as the key list and the grouped rows already had. Connection had them the other way round. The
 * second test walks every page the sidebar offers on a phone and checks each label and value against the colours their own row
 * resolves, so a page added later is held to it too.
 */
import { expect, test, type Browser } from "playwright/test";

for (const hash of ["#/console", "#/settings/connection"]) {
  test(`on a phone every trailing value on ${hash} is the label's size`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
    const page = await context.newPage();
    await page.goto("about:blank");
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
    const values = page.locator(".sh-root .sh-content :is(.ui-grouped-trailing, .ui-kv-value):visible");
    await expect(values.first()).toBeVisible({ timeout: 90_000 });
    const seen = await page.evaluate(() => {
      const body = getComputedStyle(document.querySelector(".sh-root")!).getPropertyValue("--text-body").trim();
      const probe = document.createElement("span");
      probe.style.fontSize = body;
      document.querySelector(".sh-root")!.append(probe);
      const label = getComputedStyle(probe).fontSize;
      probe.remove();
      const sizes = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content :is(.ui-grouped-trailing, .ui-kv-value)")]
        .filter((n) => n.getClientRects().length && n.textContent?.trim())
        .map((n) => ({ text: (n.textContent ?? "").trim().slice(0, 24), size: getComputedStyle(n).fontSize }));
      return { label, sizes };
    });
    expect(seen.label, "the phone's body size").toBe("17px");
    expect(seen.sizes.length, "values on the page").toBeGreaterThan(0);
    expect(seen.sizes.filter((v) => v.size !== seen.label), "values not at the label's size").toEqual([]);
    await context.close();
  });
}

/** Every address the desktop sidebar offers: each section's own page and each page listed under it. */
async function sidebarPages(browser: Browser): Promise<string[]> {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings");
  await expect(page.locator(".sh-block-app .bm-leaf[data-id^='#/settings/']").first()).toBeAttached({ timeout: 90_000 });
  const hashes = await page.evaluate(() => [
    ...[...document.querySelectorAll<HTMLElement>(".sh-block-app .bm-sec[data-id]")].map((n) => `#/${n.dataset.id}`),
    ...[...document.querySelectorAll<HTMLElement>(".sh-block-app .bm-leaf[data-id^='#/']")].map((n) => n.dataset.id!),
  ]);
  await page.close();
  return [...new Set(hashes)];
}

test("in every key-value card the label is the text colour and the value the quiet row colour, on a phone", async ({ browser }) => {
  test.setTimeout(600_000);
  const hashes = await sidebarPages(browser);
  const context = await browser.newContext({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  const page = await context.newPage();
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
  let cards = 0;
  for (const hash of hashes) {
    await page.evaluate((next) => { location.hash = next; }, hash);
    // sleep: a page has no common "painted" signal (some fill from the test double, some at once).
    await page.waitForTimeout(700);
    const seen = await page.evaluate(() => {
      /** The colour `token` resolves to where `at` stands: the shell tints windows, so it is read in the row itself. */
      const resolve = (token: string, at: Element): string => {
        const probe = document.createElement("span");
        probe.style.color = `var(${token})`;
        at.append(probe);
        const colour = getComputedStyle(probe).color;
        probe.remove();
        return colour;
      };
      const shown = (n: Element): boolean => n.getClientRects().length > 0 && Boolean(n.textContent?.trim());
      const keys = [...document.querySelectorAll(".sh-root .sh-content .ui-kv-row:not(.ui-kv-wide) > .ui-kv-key")].filter(shown);
      const values = [...document.querySelectorAll(".sh-root .sh-content .ui-kv-row:not(.ui-kv-wide) > .ui-kv-value")].filter(shown);
      const wrong = [
        ...keys.filter((n) => getComputedStyle(n).color !== resolve("--fg", n.parentElement!)).map((n) => `label "${n.textContent!.trim().slice(0, 20)}" ${getComputedStyle(n).color}`),
        ...values.filter((n) => getComputedStyle(n).color !== resolve("--fg-2", n.parentElement!)).map((n) => `value "${n.textContent!.trim().slice(0, 20)}" ${getComputedStyle(n).color}`),
      ];
      return { rows: keys.length, wrong };
    });
    if (seen.rows) cards++;
    expect.soft(seen.wrong, `${hash}: key-value labels in the text colour, values in the quiet row colour`).toEqual([]);
  }
  // Connection, About and the detail pages have key-value rows, so the walk must find some or it proved nothing.
  expect(cards, "pages with key-value rows").toBeGreaterThan(3);
  await context.close();
});
