import { expect, test } from "playwright/test";
test("dbg", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.goto("/?mock=1&proto=product&fresh=1&bg=none");
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 20000 });
  await page.waitForTimeout(3000);
  await page.keyboard.press("Control+Shift+KeyK");
  await page.locator("#palette-input").fill("Remove host");
  await page.waitForTimeout(1500);
  const a = await page.locator("#palette .result").evaluateAll((n) => n.map((x) => (x as HTMLElement).dataset.action + " | " + x.textContent));
  await page.locator("#palette-input").fill("Open shell");
  await page.waitForTimeout(1500);
  const b = await page.locator("#palette .result").evaluateAll((n) => n.map((x) => (x as HTMLElement).dataset.action + " | " + x.textContent));
  await page.locator("#palette-input").fill("test");
  await page.waitForTimeout(1500);
  const c = await page.evaluate(() => (document.querySelector("#palette") as HTMLElement | null)?.innerText.slice(0, 600));
  console.log("DBG", JSON.stringify({ a, b, c }));
});
