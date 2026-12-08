// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The sidebar tree after the owner's feedback of 2026-12-08 on production (#691, J691s): "shouldn't shell be indented under hd01?
 * if it belongs to it?" and "please make the sidebar start from the top insead of being center aligned". A host's sessions are its
 * children in the tree (one step in, on a branch that hangs from the host), the head's count is the number of sessions, the arrow
 * keys still walk the rows, and the list starts at the top of its block on a desktop and in the phone drawer.
 *
 * It runs over the test double, which has one host; two sessions are opened on it so the host has more than one child.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the product shell at `width` x `height` on the Console page and opens two terminals on the test host. */
async function withTwoSessions(page: Page, width: number, height: number): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  for (let opened = 1; opened <= 2; opened += 1) {
    await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click({ timeout: 15_000 });
    await expect(page).toHaveURL(/#\/console\/terminal\//);
    await page.evaluate(() => { location.hash = "#/console"; });
    await expect(page.locator(".sh-sidebar .bm-sec[data-open] .bm-leaf[data-depth='1']")).toHaveCount(opened, { timeout: 15_000 });
  }
}

/** Where the Console section's rows and marks are, and the branches its tree drew. */
function readTree(page: Page) {
  return page.evaluate(() => {
    const section = [...document.querySelectorAll<HTMLElement>(".sh-sidebar .bm-sec")].find((s) => s.dataset.id === "console")!;
    const left = (row: Element | null): number => Math.round(row?.querySelector(".bm-line-mark")?.getBoundingClientRect().left ?? -1);
    const host = section.querySelector<HTMLElement>(".bm-subhead[data-id]");
    const sessions = [...section.querySelectorAll<HTMLElement>(".bm-leaf[data-depth='1']")];
    const branches = section.querySelector(".bm-dim path")?.getAttribute("d") ?? "";
    const block = document.querySelector<HTMLElement>(".sh-sidebar .sh-block-app")!.getBoundingClientRect();
    const tree = document.querySelector<HTMLElement>(".sh-sidebar .sh-block-app > .sh-tree")!.getBoundingClientRect();
    return {
      host: host?.textContent?.trim() ?? "", hostMark: left(host), sessionMarks: sessions.map(left),
      count: section.querySelector(".bm-head .bm-meta")?.textContent?.trim() ?? "",
      // Every trunk is one vertical run ("V") in the one path: the section's own and one per host with sessions.
      trunks: (branches.match(/ V /g) ?? []).length,
      curves: (branches.match(/Q/g) ?? []).length,
      treeOffset: Math.round(tree.top - block.top), blockHeight: Math.round(block.height), treeHeight: Math.round(tree.height),
    };
  });
}

test("a host's sessions sit one step under the host on their own branch, and the count is the sessions [J691s]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  const seen = await readTree(page);
  expect(seen.host, "the host's caption is listed").not.toBe("");
  expect(seen.sessionMarks).toHaveLength(2);
  for (const mark of seen.sessionMarks) expect(mark - seen.hostMark, `a session's mark is one step right of its host's (${JSON.stringify(seen)})`).toBeGreaterThanOrEqual(12);
  expect(seen.trunks, "the section's trunk and the host's own trunk").toBe(2);
  expect(seen.curves, "a curve into the host and one into each session").toBe(3);
  expect(seen.count, "the head counts the sessions, not the host").toBe("2");
});

test("the arrow keys walk from the Console head through the host's sessions to the next section [J691s]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  await page.locator(".sh-sidebar .bm-sec[data-id='console'] > .bm-head").focus();
  const focused = (): Promise<string> => page.evaluate(() => (document.activeElement as HTMLElement | null)?.closest(".bm-leaf, .bm-head")?.textContent?.trim() ?? "");
  await page.keyboard.press("ArrowDown");
  expect(await focused()).toContain("shell");
  await page.keyboard.press("ArrowDown");
  expect(await focused()).toContain("shell");
  await page.keyboard.press("ArrowDown");
  expect(await focused(), "past the host's last session is the next section").toContain("Mesh");
  await page.keyboard.press("Escape");
});

for (const [label, width, height] of [["desktop", 1440, 900], ["tall desktop", 1440, 1600], ["phone drawer", 393, 852]] as const) {
  test(`the sidebar's list starts at the top of its block, on the ${label} [J691s]`, async ({ browser }) => {
    const context = await browser.newContext(label === "phone drawer" ? { hasTouch: true, isMobile: browser.browserType().name() === "chromium" } : {});
    const page = await context.newPage();
    await withTwoSessions(page, width, height);
    if (label === "phone drawer") {
      await page.getByRole("button", { name: "Show sidebar" }).first().click();
      await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
      // sleep: the drawer's slide has no completion event; 400 ms is longer than its 300 ms
      await page.waitForTimeout(400);
    }
    const seen = await readTree(page);
    expect(seen.treeOffset, `the list is ${seen.treeOffset} px below the top of its block (${JSON.stringify(seen)})`).toBeLessThanOrEqual(1);
    await context.close();
  });
}
