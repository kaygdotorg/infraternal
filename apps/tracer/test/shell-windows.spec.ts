// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Desktop windows in the product shell (#691, P1): the approved window fixes ported from the j1752 mockup tree, checked in the production build.
 * - A control that would do nothing is not drawn: the only window has no Maximise, a lone window still splits, a maximised one shows Restore.
 * - Maximise covers the app with an opaque window whose content starts at its own edge; Maximise and Restore glide, and a window going back
 *   stays screen-fixed until it lands, so its column never clips it on the way.
 * - A dragged window is one light snapshot (bounded, no ids, no edge layers) moved by `translate` and `scale` only.
 * - Over a place it would fill, the snapshot docks in an opaque drop box at one scale, at its top left, with its pill and its actions.
 * - Hovering the sidebar's edge changes nothing beside it.
 * Each case saves a picture under the evidence directory (`p1/`), for the issue.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Where a picture of one case goes. */
const shot = (name: string): string => tracerEvidencePath("p1", `${name}.png`);

/** Opens a section of the product shell at the desktop size the owner reviews (1440 × 900). */
async function open(page: Page, hash: string, theme = "ink"): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}${hash}`);
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
  await expect(page.locator(".sh-window-track .ui-window:visible").first()).toBeVisible();
}

/** Opens Secrets with its vault and one item, so the row holds three windows. */
async function threeWindows(page: Page): Promise<void> {
  await open(page, "#/secrets");
  await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
  await page.locator(".sh-root .ui-window:visible").getByText("Mail", { exact: true }).first().click();
  await expect(page.locator(".sh-window-track .ui-window:visible")).toHaveCount(3);
}

/** The header controls each visible window draws, by its title. */
const controls = (page: Page): Promise<Record<string, string[]>> => page.evaluate(() => Object.fromEntries(
  [...document.querySelectorAll<HTMLElement>(".sh-window-track .ui-window")].filter((w) => w.getClientRects().length).map((w) => [
    w.querySelector(".ui-window-host")?.textContent ?? "?",
    [...w.querySelectorAll<HTMLElement>(".ui-window-actions > .ui-window-action:not(.ui-window-more)")].filter((b) => b.getClientRects().length).map((b) => b.dataset.action ?? ""),
  ])));

/** Waits until no window is moving. */
const still = (page: Page): Promise<void> => expect.poll(() => page.evaluate(() => document.querySelectorAll(".sh-window-track .ui-window").length > 0
  && [...document.querySelectorAll<HTMLElement>(".sh-window-track .ui-window")].every((w) => w.getAnimations().length === 0)), { timeout: 5000 }).toBe(true);

test("the only window has no Maximise but still splits; among others it has one that turns into Restore", async ({ page }) => {
  for (const hash of ["#/secrets", "#/settings", "#/mesh"]) {
    await open(page, hash);
    const lone = Object.values(await controls(page));
    expect(lone, `${hash}: one window`).toHaveLength(1);
    expect(lone[0], `${hash}: the only window offers Maximise`).not.toContain("maximise");
    expect(lone[0], `${hash}: a lone window still splits right and down`).toEqual(expect.arrayContaining(["split-right", "split-down", "close"]));
  }
  await page.screenshot({ path: shot("1-lone-window-header"), clip: { x: 900, y: 0, width: 540, height: 60 } });
  // The window menu (title pill) agrees with the header.
  await page.locator(".sh-window-track .ui-window:visible .ui-window-pill").first().click();
  await expect(page.getByRole("menuitem").first()).toBeVisible();
  expect(await page.getByRole("menuitem", { name: /^(Maximise|Restore)$/ }).count(), "the only window's menu offers Maximise").toBe(0);
  await page.keyboard.press("Escape");

  await threeWindows(page);
  for (const [title, ids] of Object.entries(await controls(page))) expect(ids, `${title} among others`).toContain("maximise");
  const first = page.locator(".sh-window-track .ui-window:visible").first();
  await first.locator('[data-action="maximise"]').click();
  await still(page);
  await expect(page.locator(".ui-window[data-maximised] [data-action='maximise']")).toHaveAttribute("aria-label", "Restore");
  await expect(page.locator(".ui-window[data-maximised] [data-action='maximise']")).toBeVisible();
});

test("a maximised window covers the app opaquely from its own left edge, and Maximise and Restore glide without a clip", async ({ page }) => {
  await threeWindows(page);
  await still(page);
  const first = page.locator(".sh-window-track .ui-window:visible").first();
  await first.locator('[data-action="maximise"]').click();
  // The glide runs: the window has a motion of its own right after the press.
  expect(await page.evaluate(() => document.querySelector<HTMLElement>(".ui-window[data-maximised]")?.getAnimations().length ?? 0), "Maximise glides").toBeGreaterThan(0);
  await still(page);
  await page.screenshot({ path: shot("2-maximised") });
  const covered = await page.evaluate(() => {
    const win = document.querySelector<HTMLElement>(".ui-window[data-maximised]")!;
    const scroller = win.querySelector<HTMLElement>(".sh-body > :is(.sh-content, .sh-live-body)")!;
    const box = win.getBoundingClientRect();
    return {
      box: [box.left, box.top, box.width, box.height].map(Math.round),
      background: getComputedStyle(win).backgroundColor,
      glass: getComputedStyle(win, "::before").backdropFilter,
      mask: getComputedStyle(scroller).maskImage,
      // What is drawn at a point over the sidebar's place: the maximised window, not the sidebar.
      over: document.elementFromPoint(120, 450)?.closest(".ui-window") === win,
    };
  });
  expect(covered.box, "the window covers the app").toEqual([0, 0, 1440, 900]);
  expect(covered.background, "the maximised window is opaque").toMatch(/^rgb\(/);
  expect(covered.glass, "no glass under a maximised window").toBe("none");
  expect(covered.mask, "no side fade on a maximised window").toBe("none");
  expect(covered.over, "the window, not the sidebar, is at the sidebar's place").toBe(true);

  await page.locator(".ui-window[data-maximised] [data-action='maximise']").click();
  const flying = await page.evaluate(() => {
    const win = document.querySelector<HTMLElement>(".ui-window[data-flying]");
    if (!win) return undefined;
    return { position: getComputedStyle(win).position, moving: win.getAnimations().length };
  });
  await page.screenshot({ path: shot("2-restore-mid-glide") });
  expect(flying, "the window going back is flying").toBeDefined();
  expect(flying!.position, "screen-fixed while it flies").toBe("fixed");
  expect(flying!.moving, "Restore glides").toBeGreaterThan(0);
  await still(page);
  await expect(page.locator(".ui-window[data-flying]")).toHaveCount(0);
  const back = await page.evaluate(() => { const w = document.querySelector<HTMLElement>(".sh-window-track .sh-column > .ui-window")!; return { position: getComputedStyle(w).position, left: w.style.left }; });
  expect(back, "the window is back in its column at its own place").toEqual({ position: "absolute", left: "0px" });
  await page.screenshot({ path: shot("2-restored") });
});

test("a dragged window's snapshot copies no SVG ids and counts every SVG element against its budget", async ({ page }) => {
  await open(page, "#/secrets");
  await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
  await expect(page.locator(".sh-window-track .ui-window:visible")).toHaveCount(2);
  await still(page);
  // A small drawing with a gradient by id, and a large diagram of 600 elements, put at the top of the first window's header.
  await page.evaluate(() => {
    const ns = "http://www.w3.org/2000/svg";
    const header = document.querySelector<HTMLElement>(".sh-window-track .ui-window .ui-window-pill")!;
    const icon = document.createElementNS(ns, "svg");
    icon.innerHTML = '<defs><linearGradient id="p1-grad"><stop offset="0"/></linearGradient></defs><rect id="p1-rect" width="4" height="4" fill="url(#p1-grad)"/>';
    const big = document.createElementNS(ns, "svg");
    big.setAttribute("class", "p1-big");
    // Tiny, so the pill keeps its size and the press below still lands on it.
    for (const drawing of [icon, big]) { drawing.setAttribute("width", "1"); drawing.setAttribute("height", "1"); }
    for (let i = 0; i < 600; i++) big.append(document.createElementNS(ns, "circle"));
    header.prepend(icon, big);
  });
  const pill = page.locator(".sh-window-track .ui-window:visible .ui-window-pill").first();
  const b = (await pill.boundingBox())!;
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width / 2 + 20, b.y + 40, { steps: 2 });
  const seen = await page.evaluate(() => {
    const ghost = document.querySelector<HTMLElement>(".sh-ghost-window")!;
    return {
      nodes: ghost.querySelectorAll("*").length, ids: ghost.querySelectorAll("[id]").length,
      icon: ghost.querySelectorAll("linearGradient").length, big: ghost.querySelectorAll(".p1-big").length,
      liveGradients: document.querySelectorAll("#p1-grad").length,
    };
  });
  await page.keyboard.press("Escape");
  await page.mouse.up();
  expect(seen.ids, "no id from the drawings reaches the page twice").toBe(0);
  expect(seen.liveGradients, "the live window's gradient id stays unique").toBe(1);
  expect(seen.icon, "the small drawing is still copied").toBe(1);
  expect(seen.big, "a drawing larger than the budget is left out").toBe(0);
  expect(seen.nodes, "the snapshot is bounded").toBeLessThanOrEqual(420);
});

test("Maximise and Restore from the title pill's menu glide on a pointer, as the header button does", async ({ page }) => {
  await threeWindows(page);
  await still(page);
  for (const name of ["Maximise", "Restore"]) {
    await page.locator(".sh-window-track .ui-window:visible .ui-window-pill").first().click();
    await page.getByRole("menuitem", { name, exact: true }).click();
    const moving = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-window-track .ui-window")].some((w) => w.getAnimations().length > 0));
    expect(moving, `${name} from the menu glides`).toBe(true);
    await still(page);
  }
});

test("a dragged window is one light snapshot that docks in an opaque drop box with its header", async ({ page }) => {
  await open(page, "#/secrets");
  await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
  await expect(page.locator(".sh-window-track .ui-window:visible")).toHaveCount(2);
  await still(page);
  const pill = page.locator(".sh-window-track .ui-window:visible .ui-window-pill").first();
  const b = (await pill.boundingBox())!;
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width / 2 + 20, b.y + 40, { steps: 2 });
  const snapshot = await page.evaluate(() => {
    const ghost = document.querySelector<HTMLElement>(".sh-ghost-window")!;
    return { nodes: ghost.querySelectorAll("*").length, ids: ghost.querySelectorAll("[id]").length, edges: ghost.querySelectorAll(".ui-edge, .ui-edge-shield").length };
  });
  expect(snapshot.nodes, "the snapshot is bounded").toBeLessThanOrEqual(420);
  expect(snapshot.ids, "the snapshot carries no ids").toBe(0);
  expect(snapshot.edges, "the snapshot has no edge layers").toBe(0);
  // Every move writes translate and scale on the snapshot's own layer only: nothing inside it is ever written.
  await page.evaluate(() => {
    const ghost = document.querySelector<HTMLElement>(".sh-ghost-window")!;
    const log: string[] = [];
    (window as unknown as { p1Writes: string[] }).p1Writes = log;
    new MutationObserver((records) => { for (const r of records) log.push((r.target as HTMLElement).className); }).observe(ghost.firstElementChild!, { attributes: true, subtree: true });
  });
  // Over the row's end: a new column, which the window would fill.
  await page.mouse.move(1400, 450, { steps: 12 });
  await expect(page.locator(".sh-drop[data-on][data-solid]")).toBeVisible();
  await expect(page.locator(".sh-ghost-window[data-docked]")).toHaveCount(1);
  // sleep: the snapshot glides into the box over --t-pop; the picture and the measure are taken at rest
  await page.waitForTimeout(400);
  await page.screenshot({ path: shot("3-4-drop-box-new-column") });
  const docked = await page.evaluate(() => {
    const ghost = document.querySelector<HTMLElement>(".sh-ghost-window")!, zone = document.querySelector<HTMLElement>(".sh-drop")!;
    const g = ghost.firstElementChild!.getBoundingClientRect(), z = zone.getBoundingClientRect();
    const words = document.querySelector<HTMLElement>(".sh-drop-label")!;
    return {
      scale: getComputedStyle(ghost).scale.split(" "),
      inside: g.left >= z.left - 0.5 && g.top >= z.top - 0.5 && g.right <= z.right + 0.5 && g.bottom <= z.bottom + 0.5,
      topLeft: [Math.round(g.left - z.left), Math.round(g.top - z.top)],
      opaque: getComputedStyle(zone).backgroundColor,
      pill: Boolean(ghost.querySelector(".ui-window-pill .ui-window-host")?.textContent),
      actions: ghost.querySelectorAll(".ui-window-actions > .ui-window-action:not([hidden]):not(.ui-window-more)").length,
      words: words.textContent, wordsShown: getComputedStyle(words).opacity === "1",
      wordsOnTop: Number(getComputedStyle(words).zIndex) > Number(getComputedStyle(ghost).zIndex),
    };
  });
  expect(docked.scale.length, "one uniform scale").toBe(1);
  expect(docked.inside, "the snapshot is inside its box").toBe(true);
  expect(docked.topLeft, "anchored at the box's top left, inside its outline").toEqual([2, 2]);
  expect(docked.opaque, "the box is opaque").toMatch(/^rgb\(/);
  expect(docked.pill, "the box shows the window's pill").toBe(true);
  expect(docked.actions, "the box shows the window's action pill").toBeGreaterThanOrEqual(3);
  expect(docked.words).toBe("New column here");
  expect(docked.wordsShown && docked.wordsOnTop, "the words read above the snapshot").toBe(true);
  // Over the other window's centre: a swap, also a place the window fills.
  const other = (await page.locator(".sh-window-track .ui-window:visible").nth(1).boundingBox())!;
  await page.mouse.move(other.x + other.width / 2, other.y + other.height / 2, { steps: 8 });
  // sleep: as above, the glide between boxes runs over --t-pop
  await page.waitForTimeout(400);
  await page.screenshot({ path: shot("3-4-drop-box-swap") });
  const writes = await page.evaluate(() => (window as unknown as { p1Writes: string[] }).p1Writes);
  expect(writes, "nothing inside the snapshot is written while it moves").toEqual([]);
  await page.keyboard.press("Escape");
  await page.mouse.up();
  await expect(page.locator(".sh-ghost, .sh-drop, .sh-drop-label")).toHaveCount(0);
});

for (const theme of ["ink", "latte"]) {
  test(`hovering the sidebar's resize handle changes nothing beside it (${theme})`, async ({ page }) => {
    await open(page, "#/secrets", theme);
    const edge = (await page.locator(".sh-sidebar-edge").boundingBox())!;
    const side = (await page.locator(".sh-sidebar").boundingBox())!;
    const mark = await page.locator(".sh-sidebar-edge .ui-split-mark").boundingBox();
    const markY = mark ? mark.y : edge.y + edge.height / 2, markH = mark ? mark.height : 40;
    const x = Math.max(0, Math.floor(side.x + side.width - 40));
    const strips = [
      { x, y: Math.floor(side.y + 60), width: 90, height: Math.max(20, Math.floor(markY - side.y - 80)) },
      { x, y: Math.ceil(markY + markH + 20), width: 90, height: 120 },
    ];
    // The pointer rests on the page's corner, away from every row.
    await page.mouse.move(2, 2);
    // sleep: a hover mark fades over the press time; the picture is taken at rest
    await page.waitForTimeout(400);
    const away = await Promise.all(strips.map((clip) => page.screenshot({ clip })));
    await page.mouse.move(edge.x + edge.width / 2, markY + markH / 2, { steps: 3 });
    // sleep: as above
    await page.waitForTimeout(400);
    const over = await Promise.all(strips.map((clip) => page.screenshot({ clip })));
    await page.screenshot({ path: shot(`8-sidebar-handle-hover-${theme}`), clip: { x: Math.max(0, x - 60), y: 0, width: 200, height: 900 } });
    expect(away.map((picture, index) => picture.equals(over[index]!)), "the page beside the edge is the same with the pointer on the handle").toEqual([true, true]);
  });
}
