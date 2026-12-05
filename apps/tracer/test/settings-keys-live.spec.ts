/**
 * Settings → You → Apps lists the person's API keys in D370's fixed groups and can revoke one (J1814, D343, D370).
 * The test double behind `?mock=1` serves three sign-in keys from memory, in the same shape the server lists them.
 */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Where this spec writes screenshots. */
const captures = tracerEvidencePath("settings-keys-live");
/** Desktop and phone viewports. */
const sizes = [
  { name: "desktop", width: 1440, height: 900, touch: false, dpr: 2 },
  { name: "phone", width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** The Apps settings window the list lives in. */
const window_ = '.ui-window[data-window-id="s-you-apps"]';

/** Opens the Apps window the way the other settings specs do and waits for the live list to draw. */
async function open(page: Page, extra = ""): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=ink&bg=none&sessions=0&at=you.apps${extra}`);
  await expect(page.locator(window_)).toBeVisible({ timeout: 20_000 });
  await expect(page.locator(`${window_} .cl-keys-live`)).toBeVisible({ timeout: 10_000 });
}

for (const size of sizes) {
  test(`keys list: fixed groups, revoke and a refused revoke at ${size.name}`, async ({ browser }) => {
    test.setTimeout(120_000);
    await mkdir(captures, { recursive: true });
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, hasTouch: size.touch, isMobile: size.touch, deviceScaleFactor: size.dpr });
    const page = await context.newPage();
    try {
      await open(page, "&keysfail=revoke");
      const live = page.locator(`${window_} .cl-keys-live`);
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
      const terminal = live.locator('.cl-keys-scopes .ui-chip[data-scope="terminal:connect"]');
      await terminal.click();
      await expect(terminal).toHaveAttribute("aria-pressed", "true");
      await expect(live.locator(".ui-chip-field .ui-chip")).toHaveText(["terminal:connect"]);
      await expect(rows).toHaveCount(1);
      await live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]').click();
      await expect(rows).toHaveCount(1);
      await live.locator('.cl-keys-scopes .ui-chip[data-scope="status:read"]').click();
      await expect(page.getByText("No key matches.")).toBeVisible();
      await live.locator('.cl-keys-scopes .ui-chip[data-scope="status:read"]').click();
      await terminal.click();
      await expect(terminal).toHaveAttribute("aria-pressed", "false");
      await live.locator('.cl-keys-scopes .ui-chip[data-scope="hosts:read"]').click();
      await expect(live.locator(".ui-chip-field .ui-chip")).toHaveCount(0);
      await expect(rows).toHaveCount(3);
      // A scope id typed in the field and ended with a space becomes the same chip, and its toggle shows pressed.
      await live.locator(".ui-chip-text").fill("keys:write ");
      await expect(live.locator('.cl-keys-scopes .ui-chip[data-scope="keys:write"]')).toHaveAttribute("aria-pressed", "true");
      await expect(rows).toHaveCount(1);
      await live.locator('.cl-keys-scopes .ui-chip[data-scope="keys:write"]').click();
      await expect(rows).toHaveCount(3);
      await page.screenshot({ path: resolve(captures, `list-${size.name}.png`) });

      // The first revoke is refused by the double: the row stays and a toast says why.
      const claude = live.locator('.ui-sp-device[data-id="k2"]');
      await claude.getByRole("button", { name: "Revoke Claude Code" }).click();
      await page.locator(".ui-row-ask-yes").click();
      await expect(page.locator(".ui-toast").filter({ hasText: "Couldn't revoke this key" })).toBeVisible();
      await expect(rows).toHaveCount(3);
      await expect(claude).not.toHaveAttribute("aria-busy", "true");

      // The second succeeds: the row fades out and the list is read again.
      await claude.getByRole("button", { name: "Revoke Claude Code" }).click();
      await page.screenshot({ path: resolve(captures, `confirm-${size.name}.png`) });
      await page.locator(".ui-row-ask-yes").click();
      await expect(rows).toHaveCount(2, { timeout: 5000 });
      await expect(live.locator('.ui-sp-device[data-id="k2"]')).toHaveCount(0);
      await page.screenshot({ path: resolve(captures, `after-revoke-${size.name}.png`) });
    } finally {
      await context.close();
    }
  });
}
