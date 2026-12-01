/** The New window picker groups machine choices in cards with full-row selection. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("appwin-picker-grouped-rows");
/** Platform shortcut that opens the app and shell picker. */
const paletteShortcut = process.platform === "darwin" ? "Meta+K" : "Control+Shift+K";
/** Desktop and phone viewports checked for each theme. */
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
    // The product mock can seed either build-01 or the local test host; the picker needs any admitted shell.
    await expect(page.getByRole("option", { name: /Open shell on/ })).toBeVisible({ timeout: 25_000 });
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
      return { cardWidth: card.width, borders, rows: rows.map((row) => {
        const name = row.querySelector<HTMLElement>(".aw-name")!;
        const sub = row.querySelector<HTMLElement>(".aw-sub")!;
        const nameRect = name.getBoundingClientRect(), subRect = sub.getBoundingClientRect();
        return {
          width: row.getBoundingClientRect().width,
          height: row.getBoundingClientRect().height,
          tinted: row.classList.contains("ui-list-tint"),
          name: name.textContent?.trim() ?? "",
          sub: sub.textContent?.trim() ?? "",
          sameLine: Math.min(nameRect.bottom, subRect.bottom) > Math.max(nameRect.top, subRect.top)
            && nameRect.right <= subRect.left + 1,
        };
      }) };
    }));
    expect(metrics.every(({ rows }) => rows.length > 0 && rows.every((row) => row.tinted))).toBe(true);
    expect(metrics.every(({ cardWidth, borders, rows }) => rows.every((row) => Math.abs(row.width - (cardWidth - borders)) <= 1))).toBe(true);
    const knownShortPairs = metrics.flatMap(({ rows }) => rows).filter((row) =>
      (row.name === "Shell" && row.sub === "test-host") || (row.name === "Browser" && row.sub === "Getting started"),
    );
    expect(knownShortPairs.map(({ name, sub }) => `${name}: ${sub}`)).toEqual(expect.arrayContaining(["Shell: test-host", "Browser: Getting started"]));
    expect.soft(knownShortPairs.every((row) => row.sameLine), "short row values stay beside their labels").toBe(true);
    const longTitle = "A long app window title that cannot fit beside its name and should wrap below the label";
    await page.request.post("/__mock/appwin/config", { data: { windows: [{
      window_id: 401, owner_pid: 504, app_name: "Browser", title: longTitle, bundle_id: "test.browser", app_version: "1.0",
      layer: 0, frame: [60, 40, 1200, 800], on_screen: true, app: "browser",
    }] } });
    const longRow = pop.locator(".aw-row").filter({ hasText: longTitle });
    await expect(longRow).toHaveCount(1, { timeout: 10_000 });
    await expect.poll(() => longRow.locator(".ui-row-paired").getAttribute("data-stacked"), { timeout: 10_000 }).toBe("");
    const longRowAlignment = await longRow.evaluate((row) => {
      const name = row.querySelector<HTMLElement>(".aw-name")!.getBoundingClientRect();
      const sub = row.querySelector<HTMLElement>(".aw-sub")!.getBoundingClientRect();
      return { stacked: row.querySelector(".ui-row-paired")!.hasAttribute("data-stacked"), nameLeft: name.left, nameBottom: name.bottom, subLeft: sub.left, subTop: sub.top };
    });
    expect(longRowAlignment.stacked).toBe(true);
    expect(longRowAlignment.subTop, "a long row value starts below its label").toBeGreaterThanOrEqual(longRowAlignment.nameBottom - 1);
    expect(Math.abs(longRowAlignment.subLeft - longRowAlignment.nameLeft), "a long row value aligns to the label").toBeLessThanOrEqual(1);
    await page.request.post("/__mock/appwin/config", { data: { reset: true } });
    await expect(pop.getByRole("option", { name: /Browser, Getting started/ })).toBeVisible({ timeout: 10_000 });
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
