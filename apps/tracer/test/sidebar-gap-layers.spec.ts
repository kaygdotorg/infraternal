// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The gap between the sidebar and the first window stays still while the pointer crosses it (#691, J691f).
 *
 * Owner, 2026-12-08, production recording on a desktop browser: "i have reported this flicker before ... when the cursor is
 * between the sidebar and the first window in the niri canvas - please fix". In the recording the gap switched between two
 * shades from one frame to the next while the cursor went between the arrow and the sidebar's resize cursor.
 *
 * Cause: the sidebar's resize handle lives in that gap, and its mark faded by `opacity`. While an opacity transition runs the
 * browser gives the mark a compositing layer of its own and takes it away when the transition ends, so each hover in and out
 * of the handle rebuilt the layers next to the frosted sidebar and windows. The owner's GPU drew the glass in the gap one way
 * with the extra layer and another way without it.
 *
 * This spec reads the compositor's layer tree (Chromium only) while the pointer moves slowly across the gap and wobbles on the
 * handle's edge, over a gradient background (the glass look), in both window styles. No layer may come or go. It also checks
 * that the mark still answers a hover, so the fix did not simply remove the feedback.
 */
import { expect, test, type CDPSession, type Page } from "playwright/test";

/** One layer tree the compositor reported: the DOM node behind each layer (0 for layers no node owns). */
type Tree = number[];

/** Opens the product shell on Appearance with a gradient background (glass) and the window style `style`. */
async function open(page: Page, style: "lines" | "cards"): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/themes");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  await page.getByRole("tablist", { name: "Background", exact: true }).getByRole("tab", { name: "Gradient" }).click();
  await page.locator(".cl-bg-gallery .cl-bg-swatch:visible").first().click();
  await expect(page.locator("[data-shader-bg]")).toHaveCount(1);
  if (style === "cards") {
    await page.evaluate(() => { location.hash = "#/settings/layout"; });
    await page.getByRole("tab", { name: "Cards" }).click();
    await page.evaluate(() => { location.hash = "#/settings/themes"; });
  }
  await expect(page.locator(".sh-main").first()).toHaveAttribute("data-style", style);
  await page.mouse.move(800, 600);
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
  // sleep: let the background, the style switch and any entry motion finish, so only the pointer can change the layers.
  await page.waitForTimeout(1_000);
}

/** Starts recording every layer tree the compositor reports from now on. */
async function recordLayers(cdp: CDPSession): Promise<Tree[]> {
  const trees: Tree[] = [];
  await cdp.send("DOM.enable");
  await cdp.send("DOM.getDocument", { depth: -1 });
  cdp.on("LayerTree.layerTreeDidChange", (event: { layers?: { backendNodeId?: number }[] }) => {
    trees.push((event.layers ?? []).map((layer) => layer.backendNodeId ?? 0));
  });
  await cdp.send("LayerTree.enable");
  // sleep: the first report after enabling describes the tree at rest; drop it once it has arrived.
  await new Promise((done) => setTimeout(done, 300));
  trees.length = 0;
  return trees;
}

/** Names the DOM nodes whose layer is in some of the recorded trees but not in all of them. */
async function churn(cdp: CDPSession, trees: Tree[]): Promise<string[]> {
  const sets = trees.map((tree) => new Set(tree));
  const moving = new Set<number>();
  for (const set of sets) for (const id of set) if (!sets.every((other) => other.has(id))) moving.add(id);
  const names: string[] = [];
  for (const id of moving) {
    if (!id) { names.push("(a layer with no node)"); continue; }
    const { node } = await cdp.send("DOM.describeNode", { backendNodeId: id }) as { node: { nodeName: string; attributes?: string[] } };
    const attributes = node.attributes ?? [];
    const at = attributes.indexOf("class");
    names.push(`${node.nodeName.toLowerCase()}${at >= 0 ? `.${attributes[at + 1]!.trim().split(/\s+/).join(".")}` : ""}`);
  }
  return names;
}

/** The alpha of the mark's colour now. */
async function markAlpha(page: Page): Promise<number> {
  return page.locator(".sh-sidebar-edge > .ui-split-mark").evaluate((mark) => {
    const probe = document.createElement("canvas").getContext("2d")!;
    probe.fillStyle = getComputedStyle(mark).backgroundColor;
    probe.fillRect(0, 0, 1, 1);
    return probe.getImageData(0, 0, 1, 1).data[3]! / 255 * Number(getComputedStyle(mark).opacity);
  });
}

for (const style of ["lines", "cards"] as const) {
  test(`crossing the gap beside the sidebar adds and removes no layer, in ${style} [J691f]`, async ({ page, browserName }) => {
    test.skip(browserName !== "chromium", "the layer tree is read over the Chromium protocol");
    await open(page, style);
    const sidebar = (await page.locator(".sh-sidebar").boundingBox())!;
    const edge = (await page.locator(".sh-sidebar-edge").boundingBox())!;
    const first = (await page.locator(".sh-column > .ui-window:visible").first().boundingBox())!;
    const y = sidebar.y + 160;
    const cdp = await page.context().newCDPSession(page);
    const trees = await recordLayers(cdp);

    // Slowly, half a pixel a frame, from inside the sidebar to inside the first window.
    for (let x = Math.min(sidebar.x + sidebar.width, edge.x) - 12; x <= Math.max(first.x, edge.x + edge.width) + 12; x += 0.5) {
      await page.mouse.move(x, y);
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(done)));
    }
    // A hand resting on the handle's edge: in and out of it, a pixel at a time, faster than the mark's fade.
    for (let step = 0; step < 24; step++) {
      await page.mouse.move(edge.x + (step % 2 ? 0.5 : -0.5), y);
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(done)));
    }
    await page.mouse.move(800, 600);
    // sleep: let the last fade end, when an animated layer would be dropped.
    await page.waitForTimeout(400);
    expect(await churn(cdp, trees), "compositing layers that came and went while the pointer crossed the gap").toEqual([]);
  });
}

test("the sidebar's resize mark still brightens under the pointer and fades back [J691f]", async ({ page }) => {
  await open(page, "cards");
  const rest = await markAlpha(page);
  const edge = (await page.locator(".sh-sidebar-edge").boundingBox())!;
  await page.mouse.move(edge.x + edge.width / 2, edge.y + 160);
  await expect.poll(() => markAlpha(page), { message: "the mark is stronger under the pointer" }).toBeGreaterThan(rest + 0.1);
  await page.mouse.move(800, 600);
  await expect.poll(() => markAlpha(page), { message: "the mark returns to its quiet look" }).toBeCloseTo(rest, 2);
  expect(rest, "the sidebar's mark is always faintly drawn").toBeGreaterThan(0.1);
  expect(await page.locator(".sh-sidebar-edge > .ui-split-mark").evaluate((mark) => getComputedStyle(mark).transitionProperty), "the mark eases between its looks").toContain("background-color");
});
