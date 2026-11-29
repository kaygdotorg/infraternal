// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Review captures and click-through checks for the basic-invites mockup (J1403, #643, D162).
 *
 * On a preview build it walks the mockup the way the owner will: the Settings, People window, opening a person, removing
 * and cancelling (with "Keep" first), inviting with a wrong name and then a good one, the full server, long names, ⌘K,
 * the version panel's Community line, and the screens of the invited person. Desktop 1440×900 and iPhone 393×852
 * (touch, DPR 3), in Ink and Paper, plus 320 px for the worst-case names.
 *
 * Besides the PNGs it holds the layout to TASTE: nothing scrolls sideways, the invite card stays inside its window,
 * roles end on one edge, and the Remove row starts on the names' edge.
 *
 * Off unless `J1403_CAPTURE=1`. Writes to the evidence directory under `community-invites/`.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

test.skip(process.env.J1403_CAPTURE !== "1", "set J1403_CAPTURE=1 to capture");

/** The dark and light themes of the review. */
const THEMES = ["ink", "paper"] as const;
/** The two review sizes: a laptop screen and an iPhone. */
const SIZES = [
  { id: "desktop", viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, touch: false },
  { id: "phone", viewport: { width: 393, height: 852 }, deviceScaleFactor: 3, touch: true },
] as const;

/** Names a capture outside the checkout. */
const out = (name: string): string => tracerEvidencePath("community-invites", `${name}.png`);
/** The People window's contents. */
const people = (page: Page) => page.locator(".pp-root");
/** One person's row, by the name it shows. */
const person = (page: Page, name: string) => page.locator(".pp-person").filter({ has: page.locator(".ui-sp-name", { hasText: name }) });
/** The invite card. */
const card = (page: Page) => page.getByRole("dialog", { name: "Invite someone" });

/** Lets a camera flight, a spring or a toast finish before a picture is taken. */
async function settle(page: Page, ms = 700): Promise<void> {
  // sleep: pictures are of the resting state; flights and springs end within this
  await page.waitForTimeout(ms);
}

/** Opens the preview on the People window in `scenario`. */
async function open(page: Page, theme: string, scenario: string): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&people=1&scenario=${scenario}&theme=${theme}&fps=0&at=people.everyone`);
  await expect(people(page)).toBeInViewport({ timeout: 30_000 });
  await settle(page, 1800);
}

/** Opens search with the shortcut that works from a focused terminal too, and types `query`. */
async function search(page: Page, query: string): Promise<void> {
  await page.keyboard.press("Control+Shift+K");
  const input = page.locator("#palette-input");
  await expect(input).toBeFocused();
  await input.fill(query);
  await settle(page, 500);
}

/** Where the People window is on screen: the invite card must never move it. */
const windowBox = (page: Page) => page.locator(".ui-window:has(.pp-root)").boundingBox();

/** The window's rows keep to their edges and nothing scrolls sideways. */
async function assertLayout(page: Page): Promise<void> {
  const report = await page.evaluate(() => {
    const root = document.querySelector<HTMLElement>(".pp-root")!;
    const pane = root.closest<HTMLElement>(".ui-settings-pane")!;
    const roles = [...root.querySelectorAll<HTMLElement>(".pp-role")].map((r) => r.getBoundingClientRect().right);
    const outside = [...root.querySelectorAll<HTMLElement>(".ui-sp-name, .ui-sp-sub, .pp-role, .ui-window-action, .pp-full, .pp-invite-button")]
      .filter((n) => { const r = n.getBoundingClientRect(), p = pane.getBoundingClientRect(); return r.width > 0 && (r.left < p.left - 0.5 || r.right > p.right + 1.5); })
      .map((n) => n.className);
    return { sideways: pane.scrollWidth - pane.clientWidth, roles, outside };
  });
  expect(report.sideways).toBeLessThanOrEqual(0);
  expect(report.outside).toEqual([]);
  expect(Math.max(...report.roles) - Math.min(...report.roles)).toBeLessThanOrEqual(0.5);
}

/** The invite card lies inside the window it covers. */
async function assertCardInside(page: Page): Promise<void> {
  const [inner, outer] = await Promise.all([
    card(page).boundingBox(),
    page.locator(".ui-window-body:has(.pp-flow)").boundingBox(),
  ]);
  expect(inner!.x).toBeGreaterThanOrEqual(outer!.x + 7);
  expect(inner!.y).toBeGreaterThanOrEqual(outer!.y + 7);
  expect(inner!.x + inner!.width).toBeLessThanOrEqual(outer!.x + outer!.width - 7);
  expect(inner!.y + inner!.height).toBeLessThanOrEqual(outer!.y + outer!.height - 7);
}

for (const size of SIZES) {
  for (const theme of THEMES) {
    const context = { viewport: size.viewport, deviceScaleFactor: size.deviceScaleFactor, hasTouch: size.touch, isMobile: size.touch, colorScheme: theme === "ink" ? "dark" as const : "light" as const };
    const shot = (page: Page, name: string) => page.screenshot({ path: out(`${name}-${size.id}-${theme}`) });

    test(`people window: rows, role, remove, cancel (${size.id}, ${theme})`, async ({ browser }) => {
      const ctx = await browser.newContext(context);
      const page = await ctx.newPage();
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(String(error)));
      try {
        await open(page, theme, "team");
        await expect(people(page)).toContainText("4 of 6");
        await assertLayout(page);
        await shot(page, "01-people");

        await person(page, "Asha Verma").locator(".pp-line").click();
        await expect(person(page, "Asha Verma").locator(".pp-danger")).toBeVisible();
        await settle(page);
        // Text edges, not boxes: the name field carries 2 px of padding it gives back as margin.
        const edges = await person(page, "Asha Verma").evaluate((row) => {
          const left = (selector: string): number => { const range = document.createRange(); range.selectNodeContents(row.querySelector(selector)!); return range.getBoundingClientRect().left; };
          const root = document.querySelector(".pp-root")!.getBoundingClientRect().left;
          return { name: left(".pp-line .ui-sp-name"), effect: left(".pp-effect"), remove: left(".pp-danger-name"), mark: row.querySelector(".pp-avatar")!.getBoundingClientRect().left - root };
        });
        expect(Math.abs(edges.name - edges.remove)).toBeLessThanOrEqual(0.5);
        expect(Math.abs(edges.name - edges.effect)).toBeLessThanOrEqual(0.5);
        expect(Math.abs(edges.mark)).toBeLessThanOrEqual(0.5);
        await shot(page, "02-person-open");

        await person(page, "Asha Verma").getByRole("tab", { name: "Member" }).click();
        await expect(person(page, "Asha Verma").locator(".pp-role")).toHaveText("Member");
        await settle(page);

        // Remove asks in its own row; "Keep" puts it back, "Remove" frees a place.
        await person(page, "Asha Verma").locator(".pp-danger").click();
        await expect(page.locator(".ui-row-ask[data-open]")).toBeVisible();
        await settle(page);
        await shot(page, "03-remove-asks");
        await page.locator(".ui-row-ask-no").click();
        await expect(person(page, "Asha Verma")).toHaveCount(1);
        await settle(page, 300);
        await person(page, "Asha Verma").locator(".pp-danger").click();
        await page.locator(".ui-row-ask-yes").click();
        await expect(person(page, "Asha Verma")).toHaveCount(0);
        await expect(people(page)).toContainText("3 of 6");

        // Cancelling an invite asks in its row too.
        await page.getByRole("button", { name: "Cancel invite" }).first().click();
        await expect(page.locator(".ui-row-ask[data-open]")).toBeVisible();
        await settle(page);
        await shot(page, "04-cancel-asks");
        await page.locator(".ui-row-ask-yes").click();
        await expect(page.locator(".pp-pending")).toHaveCount(0);
        await expect(people(page)).toContainText("2 of 6");
        expect(errors).toEqual([]);
      } finally {
        await ctx.close();
      }
    });

    test(`invite card: wrong names, link, new link (${size.id}, ${theme})`, async ({ browser }) => {
      const ctx = await browser.newContext(context);
      const page = await ctx.newPage();
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(String(error)));
      try {
        await open(page, theme, "team");
        const before = await windowBox(page);
        await page.getByRole("button", { name: "Invite someone" }).click();
        await expect(card(page)).toBeVisible();
        await settle(page);
        await assertCardInside(page);
        await shot(page, "05-invite-empty");

        const name = card(page).getByLabel("Username");
        const create = card(page).getByRole("button", { name: /Create link/ });
        await name.fill("root");
        await create.click();
        await expect(card(page).getByRole("alert")).toHaveText("root is a system account name. Pick another.");
        await settle(page);
        await shot(page, "06-invite-refused");
        expect(await windowBox(page)).toEqual(before);
        // Typing takes the error line away and the card resizes. A click during that makes the test driver scroll every
        // ancestor to retry, which a person's pointer never does, so each press waits for the card to rest.
        await name.fill("asha");
        await settle(page);
        await create.click();
        await expect(card(page).getByRole("alert")).toHaveText("Someone here already uses asha.");
        await settle(page);
        expect(await windowBox(page)).toEqual(before);

        await name.fill("meera");
        await settle(page);
        await card(page).getByRole("tab", { name: "Admin" }).click();
        await expect(card(page)).toContainText("Also invites and removes people");
        await card(page).getByRole("tab", { name: "Member" }).click();
        await settle(page);
        expect(await windowBox(page)).toEqual(before);
        await shot(page, "07-invite-filled");
        await create.click();
        await expect(card(page)).toContainText("Send this to meera", { timeout: 5000 });
        await settle(page);
        await assertCardInside(page);
        expect(await windowBox(page)).toEqual(before);
        await shot(page, "08-invite-link");
        await card(page).getByRole("button", { name: "Done" }).click();
        await expect(card(page)).toHaveCount(0);
        await expect(people(page)).toContainText("5 of 6");
        await expect(page.locator(".pp-pending")).toHaveCount(2);

        // Cancel and Escape leave nothing behind.
        await page.getByRole("button", { name: "Invite someone" }).click();
        await card(page).getByRole("button", { name: "Cancel" }).click();
        await expect(card(page)).toHaveCount(0);
        await page.getByRole("button", { name: "Invite someone" }).click();
        await page.keyboard.press("Escape");
        await expect(card(page)).toHaveCount(0);

        await page.getByRole("button", { name: "New link" }).first().click();
        await expect(card(page)).toContainText("Send this to priya");
        await card(page).getByRole("button", { name: "Done" }).click();
        await expect(people(page)).toContainText("5 of 6");
        expect(errors).toEqual([]);
      } finally {
        await ctx.close();
      }
    });

    test(`full, alone, long names and search (${size.id}, ${theme})`, async ({ browser }) => {
      // Four fresh page loads, each with its camera flight, do not fit the default on a shared build host.
      test.setTimeout(240_000);
      const ctx = await browser.newContext(context);
      const page = await ctx.newPage();
      try {
        await open(page, theme, "full");
        await expect(people(page)).toContainText("6 of 6");
        await expect(page.getByRole("button", { name: "Invite someone" })).toHaveCount(0);
        await expect(people(page)).toContainText("All 6 places are taken.");
        await assertLayout(page);
        await shot(page, "09-full");

        await open(page, theme, "solo");
        await expect(people(page)).toContainText("1 of 6");
        await shot(page, "10-just-you");

        await open(page, theme, "long");
        await assertLayout(page);
        await page.locator(".pp-person").nth(1).locator(".pp-line").click();
        await settle(page);
        await assertLayout(page);
        await shot(page, "11-long-names");

        await open(page, theme, "team");
        await search(page, "invite someone");
        await shot(page, "12-search");
        await page.keyboard.press("Enter");
        await expect(card(page)).toBeVisible();
      } finally {
        await ctx.close();
      }
    });

    test(`the invited person (${size.id}, ${theme})`, async ({ browser }) => {
      test.setTimeout(240_000);
      const ctx = await browser.newContext(context);
      const page = await ctx.newPage();
      const errors: string[] = [];
      page.on("pageerror", (error) => errors.push(String(error)));
      const join = async (state: string): Promise<void> => {
        await page.goto(`/?mock=1&proto=clusters&people=1&join=${state}&theme=${theme}&fps=0`);
        await expect(page.locator(".pp-join .auth-card")).toBeVisible({ timeout: 30_000 });
        await settle(page, 1800);
      };
      try {
        await join("invite");
        await expect(page.locator(".pp-join")).toContainText("kayg invited you");
        await shot(page, "13-join-start");
        await page.getByLabel("display name").fill("Priya Nair");
        await page.getByRole("button", { name: "Continue" }).click();
        await settle(page);
        await shot(page, "14-join-passkey");
        await page.getByRole("button", { name: "← back" }).click();
        await expect(page.getByLabel("display name")).toHaveValue("Priya Nair");
        await page.getByRole("button", { name: "Continue" }).click();
        await page.getByRole("button", { name: /Create passkey/ }).click();
        await expect(page.locator("#recovery-words li")).toHaveCount(24, { timeout: 5000 });
        await expect(page.getByRole("button", { name: "Open infraternal" })).toBeDisabled();
        await settle(page);
        await shot(page, "15-join-recovery");
        // The shared tick draws over the real checkbox, so the person presses the label.
        await page.getByText("I stored them somewhere safe").click();
        await page.getByRole("button", { name: "Open infraternal" }).click();
        await expect(page.locator(".pp-join")).toContainText("You're in, Priya Nair");

        for (const [state, text] of [["gone", "This invite no longer works"], ["full", "This server is full"], ["signed-in", "You're already signed in"]] as const) {
          await join(state);
          await expect(page.locator(".pp-join")).toContainText(text);
          await shot(page, `16-join-${state}`);
        }
        await page.getByRole("button", { name: "Sign out" }).click();
        await expect(people(page)).toBeInViewport({ timeout: 30_000 });
        expect(errors).toEqual([]);
      } finally {
        await ctx.close();
      }
    });

    test(`the version panel names six people (${size.id}, ${theme})`, async ({ browser }) => {
      const ctx = await browser.newContext(context);
      const page = await ctx.newPage();
      try {
        await page.goto(`/?mock=1&proto=clusters&version=1&theme=${theme}&fps=0&scene=3`);
        await expect(page.locator("#capsule")).toBeVisible({ timeout: 30_000 });
        await settle(page, 1500);
        await page.locator("#sidebar-toggle").click();
        await page.locator(".ui-version-pill").click();
        await expect(page.locator(".cl-vp")).toContainText("Every feature, unlimited hosts, up to 6 people", { timeout: 10_000 });
        await settle(page);
        await shot(page, "17-version-panel");
      } finally {
        await ctx.close();
      }
    });
  }
}

test("long names at 320 px", async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 320, height: 568 }, deviceScaleFactor: 3, hasTouch: true, isMobile: true, colorScheme: "dark" });
  const page = await ctx.newPage();
  try {
    await open(page, "ink", "long");
    await assertLayout(page);
    await page.screenshot({ path: out("18-long-names-320-ink") });
    await page.getByRole("button", { name: "Invite someone" }).click();
    await expect(card(page)).toBeVisible();
    await settle(page);
    await assertCardInside(page);
    await page.screenshot({ path: out("19-invite-320-ink") });
  } finally {
    await ctx.close();
  }
});
