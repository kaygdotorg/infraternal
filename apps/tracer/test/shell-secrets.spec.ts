// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets section of the shell (#691): vaults, a vault's items, one item with Reveal and Edit, on a wide screen and a phone.
 * It runs against the preview build, whose double supplies three invented vaults. A production build has no source and so no Secrets
 * section; the unit test `secrets.test.ts` holds the `unavailable` rule.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell at `hash` in a fresh mock session. */
async function open(page: Page, hash: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
}

/** The visible text of a window's body, so a test reads what a person reads. */
const shown = (page: Page) => page.locator(".sh-root .ui-window:visible");

test("the vaults list opens a vault beside it and the item beside that", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets");
  await expect(shown(page).getByText("Personal", { exact: true })).toBeVisible();
  await expect(shown(page).getByText("Team", { exact: true })).toBeVisible();
  await shown(page).getByText("Personal", { exact: true }).first().click();
  await expect(page).toHaveURL(/#\/secrets\/vault\/personal$/);
  await shown(page).getByText("Home Wi-Fi", { exact: true }).click();
  await expect(page).toHaveURL(/#\/secrets\/vault\/personal\/wifi$/);
  await expect(shown(page).getByText("example-home")).toBeVisible();
});

test("a secret field is masked until Reveal, and Hide masks it again", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  const item = shown(page).filter({ hasText: "Password" }).last();
  await expect(item.getByText("••••••••")).toBeVisible();
  await expect(item.getByText("example-mail-9f2c")).toHaveCount(0);
  await page.getByRole("button", { name: "Reveal" }).click();
  await expect(item.getByText("example-mail-9f2c")).toBeVisible();
  await page.getByRole("button", { name: "Hide" }).click();
  await expect(item.getByText("••••••••")).toBeVisible();
});

test("Edit shows a form; Cancel keeps the old value; Save stores the new one", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit" }).click();
  const username = page.getByRole("textbox").first();
  await expect(username).toHaveValue("kayg");
  await username.fill("someone-else");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(shown(page).getByText("kayg", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByRole("textbox").first().fill("someone-else");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(shown(page).getByText("someone-else", { exact: true }).first()).toBeVisible();
  await expect(shown(page).getByText("Today", { exact: true })).toBeVisible();
});

test("on a phone the section opens on its own page and a vault takes the whole page", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  await open(page, "#/secrets");
  await expect(page.locator(".sh-root[data-phone]")).toBeVisible();
  await expect(shown(page).getByText("Servers", { exact: true })).toBeVisible();
  await shown(page).getByText("Servers", { exact: true }).tap();
  await expect(page).toHaveURL(/#\/secrets\/vault\/servers$/);
  await expect(shown(page).getByText("Database owner")).toBeVisible();
  await context.close();
});
