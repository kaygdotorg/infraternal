/** Checks the shared key/value rows in the About and version panels at desktop and phone sizes, in Ink and Paper. */
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectKeyValueWrapping } from "./helpers/key-value-wrapping";

/** The review sizes match the owner's desktop and phone screenshots. */
const SIZES = [
  ["desktop", { width: 1440, height: 900 }, 2, false],
  ["phone", { width: 393, height: 852 }, 3, true],
] as const;

for (const [name, viewport, scale, phone] of SIZES) {
  for (const theme of ["ink", "paper"] as const) {
    test(`About facts keep words whole: ${name} ${theme}`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport,
        deviceScaleFactor: scale,
        colorScheme: theme === "ink" ? "dark" : "light",
        ...(phone ? { hasTouch: true, isMobile: true } : {}),
      });
      const page = await context.newPage();
      await page.request.post("/__mock/reset").catch(() => page.request.post("/__mock/reset"));
      await page.goto(`/?mock=1&proto=windows&fixture=none&theme=${theme}&bg=none`);
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
      await expect.poll(() => page.locator(".ui-window").count()).toBeGreaterThan(2);
      await page.locator("#sidebar-toggle").click();
      await page.locator(".ui-sidebar-user").click();
      await page.locator(".ui-anchored-popover[aria-label='Account']").getByRole("menuitem", { name: "Settings" }).click();
      await expect(page.locator(".ui-settings")).toBeVisible();
      await page.keyboard.press("Escape");
      await page.locator(".ui-sidebar-settings").click();
      const settings = page.locator(".ui-settings");
      await expect(settings).toBeVisible();
      await expect(settings.locator(".ui-settings-nav-row[aria-current='true']")).toHaveText("About");
      const rows = settings.locator(".ui-kv-row");
      await expect(rows.first()).toBeVisible({ timeout: 15_000 });
      await expectKeyValueWrapping(rows, `About ${name} ${theme}`);
      await page.screenshot({ path: tracerEvidencePath("J1416", `about-${name}-${theme}.png`) });
      await context.close();
    });

    test(`Version facts keep words whole: ${name} ${theme}`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport,
        deviceScaleFactor: scale,
        colorScheme: theme === "ink" ? "dark" : "light",
        ...(phone ? { hasTouch: true, isMobile: true } : {}),
      });
      const page = await context.newPage();
      await page.goto(`/?mock=1&proto=clusters&scene=3&version=1&theme=${theme}&bg=none`);
      await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
      await page.locator("#sidebar-toggle").click();
      const pill = page.locator(".ui-version-pill");
      await expect(pill).toBeVisible({ timeout: 10_000 });
      await pill.click();
      const panel = page.locator(".cl-vp:not([hidden])");
      await expect(panel).toBeVisible();
      const rows = panel.locator(".ui-kv-row");
      await expect(rows.first()).toBeVisible();
      await expectKeyValueWrapping(rows, `Version ${name} ${theme}`);
      await page.screenshot({ path: tracerEvidencePath("J1416", `version-${name}-${theme}.png`) });
      await context.close();
    });
  }
}
