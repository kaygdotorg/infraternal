// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The sidebar tree after the owner's feedback of 2026-12-08 on production (#691, J691s): "shouldn't shell be indented under hd01?
 * if it belongs to it?" and "please make the sidebar start from the top insead of being center aligned". A host's sessions are its
 * children in the tree (one step in, on a branch that hangs from the host), the head's count is the number of sessions, the arrow
 * keys still walk the rows, and the list starts at the top of its block on a desktop and in the phone drawer. Asked how a host
 * folds, the owner chose "Tap folds" (D492): a tap on the host folds its sessions, the fold is kept on the device, and the keys
 * fold too.
 *
 * It runs over the test double, which has one host; two sessions are opened on it so the host has more than one child.
 */
import { expect, test, type Page } from "playwright/test";

// A loaded build host can take most of a minute to mount the shell; these are waits, not speed checks.
test.describe.configure({ timeout: 180_000 });

/**
 * Opens the product shell at `width` x `height` on the Console page and opens two terminals on the test host. With `machine`, the
 * double's host takes that name and the mesh is seeded, so the mesh knows the host as a machine.
 */
async function withTwoSessions(page: Page, width: number, height: number, machine?: string): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  if (machine) {
    await page.request.post("/__mock/hostname", { data: { name: machine } });
    await page.request.post("/__mock/mesh", { data: {} });
  }
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  await expect(page.locator(".sh-root")).toHaveCount(1, { timeout: 60_000 });
  for (let opened = 1; opened <= 2; opened += 1) {
    await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click({ timeout: 60_000 });
    await expect(page).toHaveURL(/#\/console\/terminal\//, { timeout: 30_000 });
    await page.evaluate(() => { location.hash = "#/console"; });
    await expect(page.locator(".sh-sidebar .bm-sec[data-open] .bm-leaf[data-depth='1']")).toHaveCount(opened, { timeout: 30_000 });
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

/** The words of the focused sidebar row. */
const focused = (page: Page): Promise<string> => page.evaluate(() => (document.activeElement as HTMLElement | null)?.closest(".bm-leaf, .bm-head, .bm-subhead")?.textContent?.trim() ?? "");
/** The Console section's host caption. */
const hostRow = (page: Page) => page.locator(".sh-sidebar .bm-sec[data-id='console'] .bm-subhead[data-id]").first();
/** How many of the host's sessions are shown (not folded away). */
const shownSessions = (page: Page) => page.locator(".sh-sidebar .bm-sec[data-id='console'] .bm-row[data-parent]:not([data-folded])");

test("the arrow keys walk from the Console head through the host and its sessions to the next section [J691s]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  await page.locator(".sh-sidebar .bm-sec[data-id='console'] > .bm-head").focus();
  const focused = (): Promise<string> => page.evaluate(() => (document.activeElement as HTMLElement | null)?.closest(".bm-leaf, .bm-head, .bm-subhead")?.textContent?.trim() ?? "");
  await page.keyboard.press("ArrowDown");
  expect(await focused(), "the host is a row of the keys' walk").toContain("test-host");
  await page.keyboard.press("ArrowDown");
  expect(await focused()).toContain("shell");
  await page.keyboard.press("ArrowDown");
  expect(await focused()).toContain("shell");
  await page.keyboard.press("ArrowDown");
  expect(await focused(), "past the host's last session is the next section").toContain("Mesh");
  await page.keyboard.press("Escape");
});

test("a tap on the host folds its sessions, shows their count, and the fold is kept after a reload [J691s, D492]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  await expect(shownSessions(page)).toHaveCount(2);
  await hostRow(page).click();
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  await expect(shownSessions(page)).toHaveCount(0);
  await expect(hostRow(page).locator(".bm-fold-count"), "a folded host says how many sessions it holds").toHaveText("2");
  // The fold has no completion event, so poll until it has closed (a starved build host can hold the animation clock for seconds).
  const firstSession = page.locator(".sh-sidebar .bm-sec[data-id='console'] .bm-row[data-folded]").first();
  await expect.poll(() => firstSession.evaluate((row) => row.getBoundingClientRect().height), { timeout: 30_000 }).toBe(0);
  const folded = await readTree(page);
  expect(folded.trunks, "only the section's trunk is drawn while the host is folded").toBe(1);
  expect(folded.count, "the head still counts the sessions").toBe("2");
  const closed = await firstSession.evaluate((row) => ({ height: row.getBoundingClientRect().height, visibility: getComputedStyle(row.querySelector(".bm-leaf")!).visibility }));
  expect(closed, "a folded session takes no room and is hidden").toEqual({ height: 0, visibility: "hidden" });

  const hostId = await hostRow(page).getAttribute("data-id");
  // The double ends its sessions when the page goes, so after the reload a new session brings the host back: it comes back folded.
  await page.reload();
  expect(await page.evaluate(() => localStorage.getItem("tracer.shell.folded-groups")), "the fold is kept on this device").toContain(hostId!);
  await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click({ timeout: 60_000 });
  await expect(page).toHaveURL(/#\/console\/terminal\//, { timeout: 30_000 });
  await page.evaluate(() => { location.hash = "#/console"; });
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false", { timeout: 60_000 });
  await expect(shownSessions(page), "the host is still folded after the reload").toHaveCount(0);
  await hostRow(page).click();
  // The double may keep the earlier sessions as detached ones, so only "some again" is certain. The opening plays on the animation
  // clock, which a starved build host can hold for seconds.
  await expect(shownSessions(page).first()).toBeVisible({ timeout: 30_000 });
  expect(await page.evaluate(() => localStorage.getItem("tracer.shell.folded-groups")), "unfolding forgets the fold").not.toContain(hostId!);
});

test("from the keys a host folds with Left and Return and unfolds with Right, and a session goes up to its host [J691s, D492]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  await hostRow(page).focus();
  await page.keyboard.press("ArrowLeft");
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  await page.keyboard.press("ArrowRight");
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("ArrowRight");
  expect(await focused(page), "Right on an open host goes to its first session").toContain("shell");
  await page.keyboard.press("ArrowLeft");
  expect(await focused(page), "Left on a session goes up to its host").toContain("test-host");
  await page.keyboard.press("Enter");
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  await page.keyboard.press(" ");
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "true");
  // Last, as it previews Mesh: with the host folded, Down from the host skips its sessions.
  await page.keyboard.press("ArrowLeft");
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  await page.keyboard.press("ArrowDown");
  expect(await focused(page), "a folded host's sessions are skipped").toContain("Mesh");
  await page.keyboard.press("Escape");
});

test("folding the host of the session on screen moves the sidebar's one tab stop to the host [J691s, D492]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900);
  // The session on screen holds the tab stop; folding its host hides it, so the stop must move to the host or Tab skips the tree.
  await page.locator(".sh-sidebar .bm-sec[data-id='console'] .bm-leaf[data-depth='1']").first().click();
  await expect(page).toHaveURL(/#\/console\/terminal\//, { timeout: 30_000 });
  await hostRow(page).click();
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  const stops = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-sidebar .sh-tree [tabindex='0']")].map((row) => ({ host: row.matches(".bm-subhead"), shown: row.getClientRects().length > 0 && getComputedStyle(row).visibility !== "hidden" })));
  expect(stops, "one tab stop, on the folded host").toEqual([{ host: true, shown: true }]);
});

test("a tap on the host only folds; its row menu opens the machine [J691s, D492]", async ({ page }) => {
  await withTwoSessions(page, 1440, 900, "build-01");
  const before = page.url();
  await hostRow(page).click();
  await expect(hostRow(page)).toHaveAttribute("aria-expanded", "false");
  expect(page.url(), "a tap on the host opens nothing").toBe(before);
  await hostRow(page).click({ button: "right" });
  await page.getByRole("menuitem", { name: "Open machine" }).click({ timeout: 30_000 });
  await expect(page, "the machine's page in the Mesh").toHaveURL(/#\/mesh\/nodes\//, { timeout: 30_000 });
});

/**
 * A tree the shell rebuilds has its current row the moment it is built (#1133). The shell rebuilds a tree whenever its sections change,
 * here when a terminal opens and its session joins the host. The tree used to mark its current row only in its first layout, which
 * waits for the resize observer, so for up to a frame a rebuilt tree had none and a measure taken then ("current row is not drawn" in
 * shell-parity) failed under load. A mutation observer sees each rebuild as it happens and reads the current row in the same task,
 * before any frame, then reads it again two frames later; the two must agree. Each rebuild that ends with a current row is checked,
 * and there must be at least one, so the test cannot pass on nothing.
 */
test("a rebuilt tree marks its current row as it is built, before the next frame [#1133]", async ({ page }) => {
  await page.addInitScript(() => {
    const seen: { built: string; drawn: string }[] = [];
    (window as unknown as { rebuilds1133: typeof seen }).rebuilds1133 = seen;
    const builds = new WeakMap<Element, number>();
    const current = (tree: Element): string => tree.querySelector<HTMLElement>(".bm-leaf[aria-current]")?.dataset.id ?? "";
    // A build puts a new marker in the tree's host, so a record that adds one is a whole new tree.
    new MutationObserver((records) => {
      for (const { target, addedNodes } of records) {
        if (!(target instanceof HTMLElement) || ![...addedNodes].some((node) => node instanceof Element && node.classList.contains("bm-marker"))) continue;
        const build = (builds.get(target) ?? 0) + 1;
        builds.set(target, build);
        const built = current(target);
        // Two frames: the resize observer has run its first layout by then. A tree rebuilt again meanwhile is checked by its newer build.
        requestAnimationFrame(() => requestAnimationFrame(() => {
          if (builds.get(target) === build && target.isConnected) seen.push({ built, drawn: current(target) });
        }));
      }
    }).observe(document, { childList: true, subtree: true });
  });
  await withTwoSessions(page, 1440, 900);
  const rebuilds = await page.evaluate(async () => {
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(done))));
    return (window as unknown as { rebuilds1133: { built: string; drawn: string }[] }).rebuilds1133;
  });
  const marked = rebuilds.filter(({ drawn }) => drawn);
  expect(marked.length, `rebuilds that end with a current row (${JSON.stringify(rebuilds)})`).toBeGreaterThan(0);
  for (const { built, drawn } of marked) expect(built, `the current row as the tree was built, ${drawn} once it was laid out`).toBe(drawn);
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
