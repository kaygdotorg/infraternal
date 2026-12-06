// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Settings → You → Apps lists the person's API keys in D370's fixed groups and can revoke one (J1814, D343, D370).
 * The page lives in the shell (`#/settings/you/apps`, #691). The spec answers `/auth/api-list` and `/auth/api-revoke` itself
 * with three sign-in keys, in the exact contract the server speaks (`{ keys, next_cursor }`, then a dry run that returns a
 * review token and a commit that spends it), so the product's own reader and revoke path run unchanged.
 */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Locator, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Where this spec writes screenshots. */
const captures = tracerEvidencePath("settings-keys-live");
/** Desktop and phone viewports. */
const sizes = [
  { name: "desktop", width: 1440, height: 900, touch: false, dpr: 2 },
  { name: "phone", width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** The live key list in the window the shell shows. */
const LIVE = ".sh-root .ui-window[aria-current] .cl-keys-live";
/** One day in seconds. */
const DAY = 86_400;

/**
 * Serves three keys from memory for this page, the way the server lists and revokes them. The first commit of a revoke is
 * refused once, so the failure toast can be checked; later commits remove the key, so the list read after them is shorter.
 */
async function serveKeys(page: Page): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const keys = [
    { id: "k1", device: "laptop", scopes: ["hosts:read", "sessions:read", "status:read"], days: 28 },
    { id: "k2", device: "Claude Code", scopes: ["hosts:read", "terminal:connect", "keys:read", "keys:write"], days: 21 },
    { id: "k3", device: "build script", scopes: ["hosts:read", "status:read"], days: 24 },
  ];
  let refuse = true;
  await page.route("**/auth/api-list", (route) => route.fulfill({
    json: { keys: keys.map(({ days, ...k }) => ({ ...k, expires_at: now + days * DAY, hard_expires_at: now + days * DAY })) },
  }));
  await page.route("**/auth/api-revoke", (route) => {
    const body = route.request().postDataJSON() as { id: string; dry_run: boolean; review_token?: string };
    if (body.dry_run) return route.fulfill({ json: { review_token: `review-${body.id}` } });
    if (body.review_token !== `review-${body.id}`) return route.fulfill({ status: 400, json: { error: "review" } });
    if (refuse) { refuse = false; return route.fulfill({ status: 409, json: { error: "refused once by the spec" } }); }
    keys.splice(keys.findIndex((k) => k.id === body.id), 1);
    return route.fulfill({ json: { ok: true } });
  });
}

/** Opens You → Apps in the shell's test double and waits for the live list to draw. */
async function open(page: Page): Promise<void> {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await serveKeys(page);
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink&bg=none#/settings/you/apps");
  await expect(page.locator(LIVE)).toBeVisible({ timeout: 20_000 });
}

/** Where the list's top edge sits on screen: a tap inside the window must never scroll the page under the finger. */
const listTop = async (live: Locator): Promise<number> => (await live.boundingBox())!.y;

for (const size of sizes) {
  test(`keys list: fixed groups, revoke and a refused revoke at ${size.name}`, async ({ browser }) => {
    test.setTimeout(120_000);
    await mkdir(captures, { recursive: true });
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, hasTouch: size.touch, isMobile: size.touch, deviceScaleFactor: size.dpr });
    const page = await context.newPage();
    try {
      await open(page);
      const live = page.locator(LIVE);
      // Only the group that has keys is drawn: no Join keys (the server cannot make one yet), no empty Ended.
      await expect(live.locator("h3.ui-ts-title")).toHaveText(["Sign-in keys"]);
      const rows = live.locator(".ui-sp-device");
      await expect(rows).toHaveCount(3);
      await expect(rows.first()).toContainText("Access:");
      await expect(rows.first()).toContainText("Ends in 28 days");
      // The question is asked in the row itself: no floating card, and the row keeps its height.
      const before = (await rows.first().boundingBox())!.height;
      await rows.first().getByRole("button", { name: "Revoke laptop" }).click();
      await expect(rows.first().locator(".ui-row-ask")).toBeVisible();
      await expect(page.locator(".ui-confirm-tip")).toHaveCount(0);
      expect(Math.abs((await rows.first().boundingBox())!.height - before)).toBeLessThan(1);
      await rows.first().locator(".ui-row-ask-no").click();
      // The filter keeps the rows that match its words.
      await live.locator(".ui-chip-text").fill("claude");
      await expect(rows).toHaveCount(1);
      await live.locator(".ui-chip-text").fill("");
      await expect(rows).toHaveCount(3);
      // One toggle chip per scope held (D370, owner Z9): a tap presses it, puts the scope in the filter field and keeps only
      // the keys holding it; a second tap clears it. The toggles are the shared chip, one row, never clipped.
      const scopes = live.locator(".cl-keys-scopes .ui-chip");
      await expect(scopes).toHaveText(["hosts:read", "keys:read", "keys:write", "sessions:read", "status:read", "terminal:connect"]);
      // The list sits where it is; every chip press below is a tap inside the window, so it must not move it.
      const parked = await listTop(live);
      const press = async (chip: Locator): Promise<void> => {
        const pressed = (await chip.getAttribute("aria-pressed")) === "true";
        const field = live.locator(".ui-chip-field .ui-chip");
        const held = await field.count();
        if (size.touch) {
          // A finger lands where the chip is, without first scrolling it into view the way a scripted tap does.
          // It waits until the chip has stopped moving (the field above it may still be settling), as a finger would.
          let box = (await chip.boundingBox())!;
          for (let again = 0; again < 40; again += 1) {
            await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
            const next = (await chip.boundingBox())!;
            const still = next.x === box.x && next.y === box.y && next.width === box.width;
            box = next;
            if (still) break;
          }
          await page.touchscreen.tap(box.x + box.width / 2, box.y + box.height / 2);
        } else await chip.click();
        // The chip in the field arrives or leaves (it may animate out) before the next tap, so the layout is settled.
        await expect(chip).toHaveAttribute("aria-pressed", pressed ? "false" : "true");
        await expect(field).toHaveCount(held + (pressed ? -1 : 1));
        expect(Math.abs((await listTop(live)) - parked)).toBeLessThan(1);
      };
      const terminal = live.locator('.cl-keys-scopes .ui-chip[data-scope="terminal:connect"]');
      await press(terminal);
      await expect(terminal).toHaveAttribute("aria-pressed", "true");
      await expect(live.locator(".ui-chip-field .ui-chip")).toHaveText(["terminal:connect"]);
      await expect(rows).toHaveCount(1);
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]'));
      await expect(rows).toHaveCount(1);
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="status:read"]'));
      await expect(page.getByText("No key matches.")).toBeVisible();
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="status:read"]'));
      await press(terminal);
      await expect(terminal).toHaveAttribute("aria-pressed", "false");
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]'));
      await expect(live.locator(".ui-chip-field .ui-chip")).toHaveCount(0);
      await expect(rows).toHaveCount(3);
      // A scope id typed in the field and ended with a space becomes the same chip, and its toggle shows pressed.
      await live.locator(".ui-chip-text").fill("keys:write ");
      await expect(live.locator('.cl-keys-scopes .ui-chip[data-scope="keys:write"]')).toHaveAttribute("aria-pressed", "true");
      await expect(rows).toHaveCount(1);
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="keys:write"]'));
      await expect(rows).toHaveCount(3);
      await page.screenshot({ path: resolve(captures, `list-${size.name}.png`) });

      // The first revoke is refused once by the served keys: the row stays and a toast says why.
      const claude = live.locator('.ui-sp-device[data-id="k2"]');
      await claude.getByRole("button", { name: "Revoke Claude Code" }).click();
      await page.locator(".ui-row-ask-yes").click();
      await expect(page.locator(".ui-toast").filter({ hasText: "Couldn't revoke this key" })).toBeVisible();
      await expect(rows).toHaveCount(3);
      await expect(claude).not.toHaveAttribute("aria-busy", "true");

      // The second succeeds: the row fades out and the list is read again. Every key holds hosts:read, so that filter keeps all three.
      await press(live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]'));
      await expect(rows).toHaveCount(3);
      await claude.getByRole("button", { name: "Revoke Claude Code" }).click();
      await page.screenshot({ path: resolve(captures, `confirm-${size.name}.png`) });
      await page.locator(".ui-row-ask-yes").click();
      await expect(rows).toHaveCount(2, { timeout: 5000 });
      await expect(live.locator('.ui-sp-device[data-id="k2"]')).toHaveCount(0);
      // The list was read again, and the scope the person chose is still chosen.
      await expect(live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]')).toHaveAttribute("aria-pressed", "true");
      await expect(live.locator(".ui-chip-field .ui-chip")).toHaveText(["hosts:read"]);
      await page.screenshot({ path: resolve(captures, `after-revoke-${size.name}.png`) });
    } finally {
      await context.close();
    }
  });
}
