/** The New window picker groups machine choices in cards with full-row selection. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

const captures = tracerEvidencePath("appwin-picker-grouped-rows");
const paletteShortcut = process.platform === "darwin" ? "Meta+K" : "Control+Shift+K";
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`New window machine groups use inset cards in ${theme} at ${size.width}x${size.height}`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: size.width, height: size.height });
    await mkdir(captures, { recursive: true });
    await page.request.post("/__mock/reset");
    await page.request.post("/__mock/appwin/config", { data: { reset: true } });
    await page.goto(`/?mock=1&proto=product&fresh=1&bg=none&theme=${theme}&appwin=1`);
    await expect(page.locator(".ui-window").first()).toBeVisible();
    await page.keyboard.press(paletteShortcut);
    await expect(page.getByRole("option", { name: /Open shell on build-01/ })).toBeVisible({ timeout: 25_000 });
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "New window", exact: true }).click();
    const pop = page.locator(".aw-pop");
    await expect(pop).toBeVisible();
    await expect(pop.getByRole("option", { name: /Whole screen/ })).toBeVisible();
    const cards = pop.locator(".aw-group > .cl-sx-list.ui-row-card");
    await expect(cards).not.toHaveCount(0);
    const metrics = await cards.evaluateAll((elements) => elements.map((element) => {
      const card = element.getBoundingClientRect(), style = getComputedStyle(element);
      const borders = Number.parseFloat(style.borderLeftWidth) + Number.parseFloat(style.borderRightWidth);
      const rows = [...element.querySelectorAll<HTMLElement>(":scope > .aw-row")];
      return { cardWidth: card.width, borders, rows: rows.map((row) => ({ width: row.getBoundingClientRect().width, height: row.getBoundingClientRect().height, tinted: row.classList.contains("ui-list-tint") })) };
    }));
    expect(metrics.every(({ rows }) => rows.length > 0 && rows.every((row) => row.tinted))).toBe(true);
    expect(metrics.every(({ cardWidth, borders, rows }) => rows.every((row) => Math.abs(row.width - (cardWidth - borders)) <= 1))).toBe(true);
    if (size.touch) expect(metrics.flatMap(({ rows }) => rows).every((row) => row.height >= 44)).toBe(true);
    else {
      const active = pop.locator(".aw-row.ui-list-tint").first();
      await active.hover();
      await expect(active).toHaveAttribute("aria-selected", "true");
      await expect.poll(() => active.evaluate((row) => getComputedStyle(row).backgroundColor)).not.toBe("rgba(0, 0, 0, 0)");
    }
    await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
    await page.screenshot({ path: resolve(captures, `appwin-${theme}-${size.width}x${size.height}.png`) });
  });
}
