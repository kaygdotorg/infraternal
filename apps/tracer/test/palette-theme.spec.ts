/** The palette paints the selected look's shared fill in Ink and Paper, at every supported size. */
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { glassReady, settled } from "./glass-settled";
import { LEVELS, openDenseConsole, SIZES, THEMES } from "./removal-fixture";

for (const size of SIZES) for (const theme of THEMES) for (const level of LEVELS) {
  test(`palette uses the shared ${theme} ${level} fill at ${size.id}`, async ({ browser }, testInfo) => {
    test.setTimeout(120_000);
    const context = await browser.newContext({
      viewport: { width: size.width, height: size.height },
      deviceScaleFactor: 1,
      hasTouch: size.touch,
      isMobile: size.touch,
    });
    try {
      const page = await context.newPage();
      await openDenseConsole(page, theme, level);
      await glassReady(page);
      await page.keyboard.press("Control+Shift+K");
      const palette = page.locator("#palette");
      await expect(palette).toBeVisible();
      await expect(page.locator("html")).toHaveAttribute("data-look", level);
      await settled(page, "#palette");

      const paint = await palette.evaluate((element) => {
        const style = getComputedStyle(element);
        const probe = document.createElement("span");
        probe.style.background = style.getPropertyValue("--overlay");
        element.append(probe);
        const sharedFill = getComputedStyle(probe).backgroundColor;
        probe.remove();
        return {
          theme: document.documentElement.dataset.theme,
          look: document.documentElement.dataset.look,
          background: style.backgroundColor,
          sharedFill,
        };
      });
      expect(paint.theme).toBe(theme);
      expect(paint.look).toBe(level);
      expect(paint.background, "the palette must use its solved shared overlay fill without mixing it again").toBe(paint.sharedFill);

      const name = `${size.id}-${theme}-${level}`;
      const path = tracerEvidencePath("palette-theme", `${name}.png`);
      await page.screenshot({ path, animations: "disabled" });
      await testInfo.attach(name, { path, contentType: "image/png" });
    } finally {
      await context.close();
    }
  });
}
