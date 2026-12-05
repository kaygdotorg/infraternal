// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Settings > Tab bar on a phone (owner, 2026-12-04): two lists, Visible and Hidden. A switch moves a place between them; dragging a row also moves
 * it, between the lists and inside Visible, with a mouse or with a still touch hold of about 250 ms. Visible holds at most four beside Settings; a
 * fifth is refused with one plain line, never by dropping another. The bar shows Visible in its order, and the choice survives a reload.
 *
 * The touch hold is sent as pointer events with the touch pointer type, because the test browser cannot press and hold. It runs on the
 * production build over the test double.
 */
import { expect, test, type Page } from "playwright/test";

/** The shared grouped list that holds the Visible and Hidden sections. */
const LIST = ".ui-grouped-list[aria-label='Tab bar']";

/** Opens the Tab bar page on a phone. `fresh` forgets earlier choices; a reload keeps them. */
async function open(page: Page, fresh = true): Promise<void> {
  await page.setViewportSize({ width: 390, height: 844 });
  if (fresh) {
    await page.goto("about:blank");
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  }
  await page.goto(`/?mock=1&proto=product${fresh ? "&fresh=1" : ""}&theme=ink#/settings/tab-bar`);
  await expect(page.locator(`${LIST} .ui-grouped-row`).first()).toBeVisible({ timeout: 15_000 });
  if (fresh) await fill(page);
}

/** Turns places on until Visible is full, so the tests start from the case that matters; the test shell offers at least five places. */
async function fill(page: Page): Promise<void> {
  while ((await rowIds(page, "visible")).length < 4) {
    const next = (await rowIds(page, "hidden"))[0];
    expect(next, "the test shell offers at least five places").toBeDefined();
    await switchOf(page, next!).click();
  }
}

/** The ids of the rows of one list, top to bottom. */
const rowIds = (page: Page, group: "visible" | "hidden") =>
  page.locator(`${LIST} [data-group='${group}'] .ui-grouped-row`).evaluateAll((rows) => rows.map((row) => (row as HTMLElement).dataset.id!));

/** The ids the bar shows, left to right, without Settings. */
const barIds = (page: Page) =>
  page.locator(".sh-tabbar [data-tab]").evaluateAll((tabs) => tabs.map((tab) => (tab as HTMLElement).dataset.tab!).filter((id) => id !== "settings"));

/** The switch on the row of place `id`. */
const switchOf = (page: Page, id: string) => page.locator(`${LIST} .ui-grouped-row[data-id='${id}'] .ui-switch`);
/** The one plain line that says a change was refused; absent when none is shown. */
const line = (page: Page) => page.locator("[role='status'].ui-grouped-empty:not([hidden])");

/** Presses a row with a finger, holds `holdMs`, moves to `toY` and lifts. */
async function touchDrag(page: Page, id: string, toY: number, holdMs: number): Promise<void> {
  await page.evaluate(async ({ id, toY, holdMs }) => {
    const row = document.querySelector<HTMLElement>(`.ui-grouped-list[aria-label='Tab bar'] .ui-grouped-row[data-id='${id}']`)!;
    const box = row.querySelector<HTMLElement>(".ui-grouped-leaf")!.getBoundingClientRect();
    const x = box.left + 40, y = box.top + box.height / 2;
    const fire = (type: string, at: number): void => { row.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 7, pointerType: "touch", isPrimary: true, button: 0, clientX: x, clientY: at })); };
    fire("pointerdown", y);
    await new Promise((done) => setTimeout(done, holdMs));
    fire("pointermove", (y + toY) / 2);
    fire("pointermove", toY);
    fire("pointerup", toY);
  }, { id, toY, holdMs });
}

/** The vertical middle of the row `id`, or just below the last row of a list. */
const midY = (page: Page, id: string, below = false) =>
  page.locator(`${LIST} .ui-grouped-row[data-id='${id}']`).evaluate((row, after) => {
    const box = row.getBoundingClientRect();
    return after ? box.bottom - 2 : box.top + box.height / 2;
  }, below);

test("a switch moves a place between Visible and Hidden, and the bar follows", async ({ page }) => {
  await open(page);
  const start = await rowIds(page, "visible");
  expect(start).toHaveLength(4);
  const first = start[0]!;
  expect(await barIds(page)).toEqual(start);
  await switchOf(page, first).click();
  expect(await rowIds(page, "visible")).toEqual(start.slice(1));
  expect(await rowIds(page, "hidden")).toContain(first);
  expect(await barIds(page)).toEqual(start.slice(1));
  await switchOf(page, first).click();
  expect(await rowIds(page, "visible")).toEqual([...start.slice(1), first]);
  expect(await barIds(page), "a place turned on joins at the end").toEqual([...start.slice(1), first]);
  await expect(line(page)).toHaveCount(0);
});

test("dragging inside Visible reorders it, with a mouse and with a touch hold", async ({ page }) => {
  await open(page);
  const start = await rowIds(page, "visible");
  const [a, b, c, d] = start as [string, string, string, string];
  // Mouse: the first row goes below the third.
  const from = await midY(page, a), to = await midY(page, c, true);
  const box = (await page.locator(`${LIST} .ui-grouped-row[data-id='${a}'] .ui-grouped-leaf`).boundingBox())!;
  await page.mouse.move(box.x + 40, from);
  await page.mouse.down();
  await page.mouse.move(box.x + 40, (from + to) / 2, { steps: 4 });
  await page.mouse.move(box.x + 40, to, { steps: 4 });
  await page.mouse.up();
  expect(await rowIds(page, "visible")).toEqual([b, c, a, d]);
  expect(await barIds(page)).toEqual([b, c, a, d]);
  // Touch: the last row goes to the top after a hold of 300 ms.
  await touchDrag(page, d, (await midY(page, b)) - 12, 300);
  expect(await rowIds(page, "visible")).toEqual([d, b, c, a]);
  expect(await barIds(page)).toEqual([d, b, c, a]);
  // A press that moves before the hold ends is a scroll: nothing changes.
  const before = await rowIds(page, "visible");
  await touchDrag(page, a, (await midY(page, d)) - 12, 0);
  expect(await rowIds(page, "visible")).toEqual(before);
});

test("dragging between the lists moves a place, and a drop into a full Visible is refused with the line", async ({ page }) => {
  await open(page);
  const visible = await rowIds(page, "visible");
  const hidden = await rowIds(page, "hidden");
  expect(hidden.length).toBeGreaterThan(0);
  const extra = hidden[0]!;
  // Full: the drop is refused, the line names a place to turn off first, and nothing is dropped.
  await touchDrag(page, extra, await midY(page, visible[1]!), 300);
  await expect(line(page)).toContainText(/Visible is full\. Turn off .+ first\./);
  expect(await rowIds(page, "visible")).toEqual(visible);
  expect(await barIds(page)).toEqual(visible);
  // Turning one off by dragging it to Hidden makes room, and the same drop now works.
  await touchDrag(page, visible[3]!, await midY(page, hidden.at(-1)!, true), 300);
  expect(await rowIds(page, "visible")).toEqual(visible.slice(0, 3));
  expect(await rowIds(page, "hidden")).toContain(visible[3]);
  await touchDrag(page, extra, await midY(page, visible[0]!), 300);
  expect(await rowIds(page, "visible")).toEqual([extra, ...visible.slice(0, 3)]);
  await expect(line(page)).toHaveCount(0);
});

test("a switch on a fifth place is refused with the line and goes back off", async ({ page }) => {
  await open(page);
  const visible = await rowIds(page, "visible");
  const extra = (await rowIds(page, "hidden"))[0]!;
  await switchOf(page, extra).click();
  await expect(line(page)).toContainText(/Visible is full\. Turn off .+ first\./);
  await expect(switchOf(page, extra)).not.toBeChecked();
  expect(await rowIds(page, "visible")).toEqual(visible);
  expect(await barIds(page)).toEqual(visible);
  // Turning one off clears the line and lets the fifth in.
  await switchOf(page, visible[0]!).click();
  await switchOf(page, extra).click();
  await expect(line(page)).toHaveCount(0);
  expect(await rowIds(page, "visible")).toEqual([...visible.slice(1), extra]);
});

test("the choice and its order survive a reload", async ({ page }) => {
  await open(page);
  const visible = await rowIds(page, "visible");
  await switchOf(page, visible[1]!).click();
  await touchDrag(page, visible[3]!, (await midY(page, visible[0]!)) - 12, 300);
  expect(await rowIds(page, "visible")).toEqual([visible[3]!, visible[0]!, visible[2]!]);
  await open(page, false);
  expect(await rowIds(page, "visible")).toEqual([visible[3]!, visible[0]!, visible[2]!]);
  expect(await rowIds(page, "hidden")).toContain(visible[1]);
  expect(await barIds(page)).toEqual([visible[3]!, visible[0]!, visible[2]!]);
});

test("Space on a focused switch flips it, and the list does not take the key", async ({ page }) => {
  await open(page);
  const visible = await rowIds(page, "visible");
  const first = visible[0]!;
  await switchOf(page, first).focus();
  await page.keyboard.press("Space");
  await expect(switchOf(page, first)).not.toBeChecked();
  expect(await rowIds(page, "visible")).toEqual(visible.slice(1));
  expect(await barIds(page)).toEqual(visible.slice(1));
  await switchOf(page, first).focus();
  await page.keyboard.press("Space");
  expect(await rowIds(page, "visible")).toEqual([...visible.slice(1), first]);
});
