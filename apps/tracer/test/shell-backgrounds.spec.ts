// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises the D432 shader and local picture controls in the signed-in shell. */
import { expect, test } from "playwright/test";

test.use({ reducedMotion: "reduce" });

test("Shaders have their own tab and pictures require the local Developer switch", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?proto=product&fresh=1&theme=ink#/settings/themes");
  const background = page.getByRole("tablist", { name: "Background", exact: true });
  await expect(background.getByRole("tab")).toHaveText(["Solid", "Gradient", "Shader"], { timeout: 15_000 });
  await background.getByRole("tab", { name: "Gradient" }).click();
  await expect(page.locator('.cl-bg-swatch[data-id="mesh"]:visible')).toHaveCount(0);
  await background.getByRole("tab", { name: "Shader" }).click();
  await expect(page.locator(".cl-bg-gallery[aria-label=Shader] .cl-bg-swatch:visible")).toHaveCount(9);
  const power = page.getByRole("switch", { name: "Animate only on power" });
  await expect(power).not.toBeChecked();
  await power.click();
  await expect(power).toBeChecked();

  await page.evaluate(() => { location.hash = "#/settings/developer"; });
  const pictureSwitch = page.getByRole("switch", { name: "Picture backgrounds" });
  await expect(pictureSwitch).not.toBeChecked();
  await pictureSwitch.click();
  await expect(pictureSwitch).toBeChecked();
  await page.evaluate(() => { location.hash = "#/settings/themes"; });
  await background.getByRole("tab", { name: "Picture" }).click();
  const pictures = page.getByRole("radiogroup", { name: "Pictures" });
  await expect(pictures.getByRole("button", { name: "Add pictures" })).toBeVisible();
  const png = await page.evaluate(() => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 16;
    canvas.getContext("2d")!.fillRect(0, 0, 16, 16);
    return canvas.toDataURL("image/png").split(",")[1]!;
  });
  await page.locator(".cl-pic input[type=file]").setInputFiles({
    name: "fixture.png",
    mimeType: "image/png",
    buffer: Buffer.from(png, "base64"),
  });
  await expect(pictures.getByRole("radio", { name: "Picture 1" })).toBeVisible();
  await expect(page.locator('[data-shader-bg="picture"]')).toBeVisible();
  await page.getByRole("tab", { name: "Fit", exact: true }).click();
  await expect(page.getByRole("tab", { name: "Fit", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.getByRole("button", { name: "Remove the selected picture" }).click();
  await expect(pictures.getByRole("radio")).toHaveCount(0);
  await expect(page.locator('[data-shader-bg="picture"]')).toHaveCount(0);
});
