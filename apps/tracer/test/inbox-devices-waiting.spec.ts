/**
 * Devices waiting to be approved (#580) as Inbox lines, against the test double (`?waiting=1`): one line per device,
 * its three words and Review when opened, nothing approved from the card, and the longest name staying inside it.
 * Review screenshots (production build, desktop and phone, ink and paper) land in the external job evidence directory.
 */
import { tracerEvidencePath } from "./evidence-path";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";

/** Where the review screenshots go (outside the checkout). */
const OUT = tracerEvidencePath("devices-waiting");

for (const [name, viewport, scale] of [["desktop", { width: 1440, height: 900 }, 2], ["phone", { width: 393, height: 852 }, 3]] as const) {
  for (const theme of ["ink", "paper"]) {
    test(`a waiting device: its line, then its words and Review (${name}, ${theme})`, async ({ browser }) => {
      const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(name === "phone" ? { hasTouch: true, isMobile: true } : {}) });
      const page = await context.newPage();
      const approvals: string[] = [];
      page.on("request", (seen) => { if (new URL(seen.url()).pathname.startsWith("/auth/device-")) approvals.push(seen.url()); });
      await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&waiting=1`);
      await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
      await page.locator("#sidebar-toggle").click();
      await expect(page.locator("#sidebar")).toBeVisible();
      const card = page.locator(".ui-inbox:not([hidden])");
      const row = card.getByRole("button", { name: "iPhone is waiting" });
      await expect(row).toBeVisible({ timeout: 8000 });
      await expect(card.locator(".ui-inbox-count")).toHaveText("2");
      // sleep: the card grows out of the pill; the screenshot waits for the 180 ms transition to end.
      await page.waitForTimeout(500);
      await page.screenshot({ path: resolve(OUT, `collapsed-${name}-${theme}.png`) });
      await row.click();
      await expect(row).toHaveAttribute("aria-expanded", "true");
      const open = card.locator('.ui-inbox-item[data-expanded="true"]');
      await expect(open.locator(".ui-inbox-body")).toHaveText("This device asked to join. Approve it only if its screen shows these words.");
      await expect(open.locator(".ui-inbox-details")).toHaveText("unit  shock  unhappy");
      await expect(open.getByRole("button", { name: "Review" })).toBeVisible();
      // sleep: the line opens by a 180 ms height transition; the screenshot waits for it to settle.
      await page.waitForTimeout(400);
      await page.screenshot({ path: resolve(OUT, `expanded-${name}-${theme}.png`) });
      const edges = await card.evaluate((element) => {
        const outer = element.getBoundingClientRect();
        return [...element.querySelectorAll(".ui-inbox-title")].map((title) => title.getBoundingClientRect().right <= outer.right);
      });
      expect(edges).toEqual([true, true]);
      expect(approvals).toEqual([]);
      await context.close();
    });
  }
}
