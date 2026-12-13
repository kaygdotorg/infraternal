// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The browser extension's install prompt (#952, #931 Q10) in the production build over the test double.
 *
 * With no extension in the browser, Settings → You → Browser Extension says "Not found" and offers "How to install it".
 * That link must open the install steps on infraternal.com (or a store listing, once there is one), never a page or a
 * download on the server the app came from: a server's admin could swap either for a fake. The test also saves the
 * prompt as a screenshot, on a phone and on a desktop, for review.
 */
import { expect, test, type Browser, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

// A loaded build host can take most of a minute to boot the shell, and the row waits out the extension check first.
test.setTimeout(180_000);

/** Opens the product shell on the Browser Extension page at `width` x `height` and waits until its body has loaded. */
async function open(page: Page, width: number, height: number): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/you/browser-extension");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
  await page.evaluate(() => document.fonts.ready);
}

/** A page in a context with touch on a phone, or a plain one on a desktop. */
async function pageFor(browser: Browser, label: "phone" | "desktop"): Promise<Page> {
  const context = await browser.newContext(label === "phone" ? { hasTouch: true, isMobile: browser.browserType().name() === "chromium" } : {});
  return context.newPage();
}

for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  test(`"How to install it" opens the infraternal.com steps, never the server, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, label);
    // The public site is never reached from a test: any request to it gets a stand-in page.
    await page.context().route("https://infraternal.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<title>steps</title>" }));
    const served: string[] = [];
    page.context().on("request", (request) => { if (new URL(request.url()).pathname.startsWith("/downloads/")) served.push(request.url()); });
    await open(page, width, height);
    const install = page.locator(".sh-root .ui-window:visible").getByText("How to install it", { exact: true }).first();
    await expect(install).toBeVisible({ timeout: 60_000 });
    await expect(page.locator(".sh-root .ui-window:visible").getByText("Not found", { exact: true }).first()).toBeVisible();
    await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
    await page.screenshot({ path: tracerEvidencePath("extension-install", `prompt-${label}.png`) });
    const [opened] = await Promise.all([page.context().waitForEvent("page"), install.click()]);
    await opened.waitForLoadState("domcontentloaded");
    expect(opened.url()).toBe("https://infraternal.com/docs/you/browser-extension/");
    expect(served, "nothing was asked for under /downloads/").toEqual([]);
    await page.context().close();
  });
}

// The install steps page as an instance serves it: it names no download on the server, and says where the extension comes from.
test("the install steps page links no download on the server", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 900 });
  await page.goto("/docs/you/browser-extension/");
  await expect(page.getByRole("heading", { name: "Where to get it" })).toBeVisible();
  const links = await page.locator("a[href]").evaluateAll((all) => all.map((a) => (a as HTMLAnchorElement).href));
  expect(links.filter((href) => new URL(href).pathname.startsWith("/downloads/"))).toEqual([]);
  await page.getByRole("heading", { name: "Where to get it" }).scrollIntoViewIfNeeded();
  await page.screenshot({ path: tracerEvidencePath("extension-install", "docs-page.png"), fullPage: true });
});
