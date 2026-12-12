/** Add hosts keeps OS details clear of every discovery status, including compact icons (#894). */
import { expect, test } from "playwright/test";

/** Allow fractional layout rounding while still catching a one-pixel collision. */
const tolerance = 0.5;

/** Cover every status and compare ready rows with different numbers of source marks. */
const tones = { pve01: "warn", "archive-01": "off", "edge-arm": "ok", o1: "ok", o2: "ok", "build-01": "none" };

for (const width of [1440, 800, 780, 760, 393]) {
  test.describe(`Add hosts at ${width}px`, () => {
    test.use({
      viewport: { width, height: width === 393 ? 852 : 900 },
      hasTouch: width === 393,
      isMobile: width === 393,
      reducedMotion: "reduce",
    });

    test("OS details keep their space when a discovery status needs another line", async ({ page }) => {
      await page.request.post("/__mock/reset");
      await page.goto("/?mock=1&proto=product&fresh=1#/mesh/add-host");
      await expect(page.locator('.ah-row[data-host="pve01"]')).toBeVisible();
      // The retry flow uses this selector to find its live progress message.
      await expect(page.locator(".ah-summary")).toHaveCount(0);
      await page.evaluate(() => document.fonts.ready);

      const compact = width < 780;
      // At 780 the list is 434 px wide. At 800 it has just crossed the 28rem threshold.
      const subtitles = width === 780;
      for (const [id, tone] of Object.entries(tones)) {
        const row = page.locator(`.ah-row[data-host="${id}"]`);
        const facts = row.locator(".ah-meta > span").first();
        const status = row.locator(".ah-status");
        await expect(status).toHaveAttribute("data-tone", tone);
        await expect(status.locator("span")).toBeVisible({ visible: !compact });

        // The real OS must fit on one line. A release identifier can need several even at full width.
        const longOS = "Development edition " + "20261212".repeat(10);
        for (const os of [null, "OS", longOS]) {
          if (os) await facts.evaluate((node, value) => { node.textContent = value; }, os);
          const name = (await row.locator(".ah-name").boundingBox())!;
          const details = (await facts.boundingBox())!;
          const meta = (await row.locator(".ah-meta").boundingBox())!;
          const badge = (await status.boundingBox())!;
          const bounds = (await row.boundingBox())!;
          const line = await facts.evaluate(node => parseFloat(getComputedStyle(node).lineHeight));
          if (os !== longOS) expect(details.height, id).toBeLessThanOrEqual(line + tolerance);
          expect(name.y + name.height).toBeLessThanOrEqual(details.y + tolerance);
          expect(details.x + details.width).toBeLessThanOrEqual(meta.x + meta.width + tolerance);
          const overflow = os === longOS || (os === null && tone === "warn");
          if (subtitles || (!compact && overflow)) {
            expect(meta.y + meta.height, id).toBeLessThanOrEqual(badge.y + tolerance);
            expect(Math.abs(meta.x - badge.x)).toBeLessThanOrEqual(tolerance);
          } else {
            expect(meta.x + meta.width, id).toBeLessThanOrEqual(badge.x + tolerance);
            expect(badge.y, id).toBeLessThan(meta.y + meta.height);
          }
          expect(badge.x + badge.width).toBeLessThanOrEqual(bounds.x + bounds.width + tolerance);
          expect(Math.max(meta.y + meta.height, badge.y + badge.height)).toBeLessThanOrEqual(bounds.y + bounds.height + tolerance);
        }
      }

      if (compact) return;
      const blocked = page.locator('.ah-row[data-host="pve01"]');
      const warning = blocked.locator(".ah-status");
      const label = warning.locator("span");
      await label.evaluate(node => { node.textContent = (node.textContent + " ").repeat(4); });
      const meta = (await blocked.locator(".ah-meta").boundingBox())!;
      const text = (await label.boundingBox())!;
      const icon = (await warning.locator(".ah-status-icon").boundingBox())!;
      const line = await label.evaluate(node => parseFloat(getComputedStyle(node).lineHeight));
      expect(meta.y + meta.height).toBeLessThanOrEqual(text.y + tolerance);
      expect(text.height).toBeGreaterThan(2 * line);
      expect(Math.abs(icon.y + icon.height / 2 - (text.y + line / 2))).toBeLessThanOrEqual(tolerance);
    });
  });
}
