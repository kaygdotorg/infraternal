// SPDX-License-Identifier: AGPL-3.0-only
/**
 * On a phone a row's trailing value is the size of its label (#691, owner 2026-12-09, Q-R1: "17 px, like iOS (Recommended)").
 *
 * The shared rows put a value at the trailing end: a host's state in a grouped list (`.ui-grouped-trailing`), a fact beside its label
 * in a key-value card (`.ui-kv-value`). On a touch screen both were 15 px beside a 17 px label, so the value read as small print. Now
 * they are the label's 17 px and recede by colour alone. This spec opens the host list (Console) and a key-value page (Connection) on
 * a phone and checks the computed size of every value on screen against the body size the labels use.
 */
import { expect, test } from "playwright/test";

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
