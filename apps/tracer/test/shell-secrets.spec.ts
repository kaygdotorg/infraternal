// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets section of the shell (#691): vaults, a vault's items, one item with Reveal and Edit, on a wide screen and a phone,
 * and the item's field list (D455, D471): a menu per field, Show large and Show as QR behind a Reveal cover, the QR covering
 * itself when the app loses focus, the one-time code, and the edit keys (Escape cancels, Return saves).
 * It runs against the preview build, whose double supplies three invented vaults. A production build has no source and so no Secrets
 * section; the unit test `secrets-hidden.test.ts` holds the rule that it shows only after a host answered. Every value on screen here is invented.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell at `hash` in a fresh mock session, in the Ink look unless `theme` names another. */
async function open(page: Page, hash: string, theme: "ink" | "paper" = "ink"): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}${hash}`);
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
  // The choice opens beside the list and the list keeps the focus, so the address stays the list's own.
  await shown(page).getByText("Home Wi-Fi", { exact: true }).click();
  await expect(shown(page).getByText("example-home")).toBeVisible();
});

test("a secret field is masked until Reveal, and Hide masks it again", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  const item = shown(page).filter({ hasText: "Password" }).last();
  await expect(item.getByText("••••••••")).toBeVisible();
  await expect(item.getByText("example-bank-9f2c")).toHaveCount(0);
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(item.getByText("example-bank-9f2c")).toBeVisible();
  await page.getByRole("button", { name: "Hide", exact: true }).click();
  await expect(item.getByText("••••••••")).toBeVisible();
});

test("Edit shows a form; Cancel keeps the old value; Save stores the new one", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const username = page.getByLabel("Value of Username");
  await expect(username).toHaveValue("alex.demo");
  await username.fill("someone-else");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(shown(page).getByText("alex.demo", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Value of Username").fill("someone-else");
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

test("on a phone a vault's window bar has a + at its right end that starts a new login (#830, D495)", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const page = await context.newPage();
  await open(page, "#/secrets/vault/personal");
  const add = page.locator(".sh-accessory").getByRole("button", { name: "New login" });
  await expect(add).toBeVisible();
  // At the right end of the window bar: since D487 moved Close into the pill's menu, nothing in the bar sits to its right.
  const bar = page.locator(".sh-accessory");
  const buttons = await bar.locator("button:visible").evaluateAll((all) => all.map((button) => ({ label: button.getAttribute("aria-label"), right: button.getBoundingClientRect().right })));
  const after = buttons.filter((button) => button.right > buttons.find((entry) => entry.label === "New login")!.right).map((button) => button.label);
  expect(after).toEqual([]);
  await add.tap();
  await expect(page).toHaveURL(/#\/secrets\/item\/personal\/%2Bnew$|#\/secrets\/vault\/personal\/(%2B|\+)new$/);
  await expect(page.getByLabel("Value of Username")).toBeFocused();
  // An item has no New login, so its bar has no +.
  await page.keyboard.press("Escape");
  await open(page, "#/secrets/vault/personal/bank");
  await expect(page.locator(".sh-accessory").getByRole("button", { name: "New login" })).toHaveCount(0);
  await context.close();
});

/** The desktop window bar has no + of its own: the window's own actions hold New login there. */
test("on a wide screen there is no phone + (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  await expect(page.locator(".sh-accessory button:visible")).toHaveCount(0);
});

/** The field row of `name` in the open item. */
const fieldRow = (page: Page, name: string) => page.locator(".ui-field", { has: page.locator(".ui-kv-key", { hasText: name }) }).first();

/** Opens the menu of a field and chooses `action`. */
async function fieldAction(page: Page, name: string, action: string): Promise<void> {
  const row = fieldRow(page, name);
  await row.hover();
  await row.getByRole("button", { name: `Actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: action, exact: true }).click();
}

test("Escape cancels an edit and Return in a field saves it", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Value of Username").fill("typed-then-dropped");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(fieldRow(page, "Username")).toContainText("alex.demo@example.com");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Value of Username").fill("kept@example.com");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(fieldRow(page, "Username")).toContainText("kept@example.com");
});

test("Edit starts with a Name field; Save stores the new name and Escape keeps the old one (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await expect(shown(page).getByText("Bank", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const name = page.getByLabel("Name", { exact: true });
  await expect(name).toHaveValue("Bank");
  // It leads the fields: above the first field row, and it is not one of them (no title to drag, no delete).
  const order = await page.locator(".ui-fields .ui-kv-rows > *").evaluateAll((rows) => rows.map((row) => row.className.includes("ui-item-name") ? "name" : (row as HTMLElement).dataset.id ?? "add"));
  expect(order).toEqual(["name", "user", "password", "site", "add"]);
  await name.fill("Savings bank");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(shown(page).getByText("Savings bank", { exact: true })).toHaveCount(0);
  await expect(shown(page).getByText("Bank", { exact: true }).first()).toBeVisible();
  // The old name is back in the field when Edit opens again.
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(name).toHaveValue("Bank");
  await name.fill("Savings bank");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(shown(page).getByText("Savings bank", { exact: true }).first()).toBeVisible();
  await expect(shown(page).getByText("Today", { exact: true })).toBeVisible();
  // An emptied Name keeps the name there is.
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await name.fill("   ");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(shown(page).getByText("Savings bank", { exact: true }).first()).toBeVisible();
});

test("a new login's Name field starts empty and an unnamed login is named from its website (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/+new");
  const name = page.getByLabel("Name", { exact: true });
  await expect(name).toHaveValue("");
  await expect(name).toHaveAttribute("placeholder", "Taken from the website");
  await page.getByLabel("Value of Website").fill("https://www.example.org/login");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(shown(page).getByText("example.org", { exact: true }).first()).toBeVisible();
});

test("every type has its row: a live six-digit code, a masked value, a file with no Copy or views (D471)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await expect(fieldRow(page, "One-time code").locator(".ui-field-code")).toHaveText(/^\d{3}\u2009\d{3}$/);
  await expect(fieldRow(page, "One-time code").locator(".ui-otp-ring")).toBeVisible();
  await expect(fieldRow(page, "Recovery key")).toContainText("••••••••");
  await expect(fieldRow(page, "Recovery key")).not.toContainText("R3c0");
  const file = fieldRow(page, "Backup codes");
  await file.hover();
  await file.getByRole("button", { name: "Actions for Backup codes" }).click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem", { name: "Edit", exact: true })).toBeVisible();
  for (const absent of ["Copy", "Show large", "Show as QR"]) await expect(menu.getByRole("menuitem", { name: absent, exact: true })).toHaveCount(0);
});

test("Show large covers a hidden field until Reveal, then shows one numbered cell per character", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/wifi");
  await fieldAction(page, "Passphrase", "Show large");
  const view = page.getByRole("dialog", { name: "Large text: Passphrase" });
  await expect(view.getByText("This field is hidden")).toBeVisible();
  await expect(view.locator(".ui-field-cell")).toHaveCount(0);
  await view.getByRole("button", { name: "Reveal" }).click();
  await expect(view.locator(".ui-field-cell")).toHaveCount("example-wifi-passphrase".length);
  await expect(view.locator(".ui-field-pos").last()).toHaveText(String("example-wifi-passphrase".length));
  await page.keyboard.press("Escape");
  await expect(view).toHaveCount(0);
  // Revealing in the view revealed the field on the page too: one state, not two.
  await expect(fieldRow(page, "Passphrase")).toContainText("example-wifi-passphrase");
});

test("Show as QR covers itself when the app loses focus, and a one-time code's QR needs Reveal", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await fieldAction(page, "One-time code", "Show as QR");
  const view = page.getByRole("dialog", { name: "QR code: One-time code" });
  await expect(view.getByText("A QR code shows this to any camera")).toBeVisible();
  await expect(view.locator(".ui-field-qr")).toHaveCount(0);
  await view.getByRole("button", { name: "Reveal" }).click();
  await expect(view.locator(".ui-field-qr svg path")).toHaveCount(1);
  // The browser says the app lost focus; the code hides at once, with no timer.
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await expect(view.locator(".ui-field-qr")).toHaveCount(0);
  await expect(view.getByText("Hidden while the app was in the background")).toBeVisible();
  await view.getByRole("button", { name: "Show again" }).click();
  await expect(view.locator(".ui-field-qr svg path")).toHaveCount(1);
});

test("an open view closes when the window shows another item, and the next item starts masked", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await fieldAction(page, "Password", "Show large");
  await expect(page.getByRole("dialog", { name: "Large text: Password" }).locator(".ui-field-cell").first()).toBeVisible();
  await page.evaluate(() => { location.hash = "#/secrets/vault/personal/bank"; });
  await expect(page.locator(".ui-field-view")).toHaveCount(0);
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  await expect(fieldRow(page, "Password")).not.toContainText("example-bank-9f2c");
});

test("on a phone, editing shows Cancel and Save on the page and field buttons are 44 px", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const page = await context.newPage();
  await open(page, "#/secrets/vault/personal/forge");
  const more = fieldRow(page, "Username").getByRole("button", { name: "Actions for Username" });
  const box = (await more.boundingBox())!;
  expect(Math.round(box.width)).toBeGreaterThanOrEqual(44);
  expect(Math.round(box.height)).toBeGreaterThanOrEqual(44);
  await more.tap();
  await page.getByRole("menuitem", { name: "Edit", exact: true }).tap();
  const bar = page.locator(".sh-edit-bar");
  await expect(bar).toBeVisible();
  await page.getByLabel("Value of Username").fill("phone-edit");
  await bar.getByRole("button", { name: "Save" }).tap();
  await expect(bar).toBeHidden();
  await expect(fieldRow(page, "Username")).toContainText("phone-edit");
  await context.close();
});

/**
 * The space from the last drawn box above the Record heading (the fields card, or Cancel and Save on a phone) to the heading,
 * and the group gap token it must equal, both in CSS pixels.
 */
const recordGap = (page: Page): Promise<{ gap: number; token: number }> => page.locator(".ui-kv-group", { hasText: "Record" }).last().evaluate((heading) => {
  const content = heading.closest(".sh-content")!;
  const top = heading.getBoundingClientRect().top;
  let above = -Infinity;
  for (const box of content.querySelectorAll<HTMLElement>(".ui-row-card, .sh-edit-bar")) {
    const rect = box.getBoundingClientRect();
    if (rect.height && rect.bottom <= top + 0.5) above = Math.max(above, rect.bottom);
  }
  const probe = document.createElement("div");
  probe.style.height = "var(--sh-group-gap)";
  content.append(probe);
  const token = probe.getBoundingClientRect().height;
  probe.remove();
  return { gap: top - above, token };
});

test("Record stays one group gap below the fields while an edit is open, on a desktop and a phone (#928)", async ({ page, browser }) => {
  // Owner, 2026-12-12: "spacing changed between last field of a section and the next heading". Cancel and Save stood between
  // the fields and Record, hidden by a style rule on a desktop, and Record lost its gap as soon as Edit was pressed.
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await expect(page.locator(".ui-kv-group", { hasText: "Record" })).toBeVisible();
  const read = await recordGap(page);
  expect(Math.abs(read.gap - read.token)).toBeLessThanOrEqual(0.5);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.locator(".ui-field-add")).toBeVisible();
  const edit = await recordGap(page);
  expect(Math.abs(edit.gap - edit.token)).toBeLessThanOrEqual(0.5);

  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const phone = await context.newPage();
  await open(phone, "#/secrets/vault/personal/mail");
  await phone.getByRole("button", { name: "Actions for Username" }).tap();
  await phone.getByRole("menuitem", { name: "Edit", exact: true }).tap();
  await expect(phone.locator(".sh-edit-bar")).toBeVisible();
  const phoneEdit = await recordGap(phone);
  expect(Math.abs(phoneEdit.gap - phoneEdit.token)).toBeLessThanOrEqual(0.5);
  await context.close();
});

/** The whole page as markup: every attribute and text node a script or an extension reading the page could see. */
const pageMarkup = (page: Page): Promise<string> => page.evaluate(() => document.documentElement.outerHTML);

test("an unrevealed hidden value is nowhere in the page, and a press on it still copies it (#830)", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  const password = fieldRow(page, "Password");
  await expect(password).toContainText("••••••••");
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
  await password.locator(".ui-kv-value").click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("example-bank-9f2c");
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
});

/** The field ids the preview source handed out through `reveal` since the last read (secrets-preview.ts). */
const takeReveals = (page: Page): Promise<string[]> => page.evaluate(() => window.__tracerSecretsPreviewDouble!.takeReveals());

test("an item reads its secret values only when asked: Reveal, Copy, Show large and Edit each read one (#830, P1-1)", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  // Opening the item drew it without reading any secret.
  expect(await takeReveals(page)).toEqual([]);
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(fieldRow(page, "Password")).toContainText("example-bank-9f2c");
  expect(await takeReveals(page)).toEqual(["password"]);
  await page.getByRole("button", { name: "Hide", exact: true }).click();
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
  // Copy reads the value at the press and leaves nothing in the page.
  await fieldAction(page, "Password", "Copy");
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("example-bank-9f2c");
  expect(await takeReveals(page)).toEqual(["password"]);
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
  await fieldAction(page, "Password", "Show large");
  const large = page.getByRole("dialog", { name: "Large text: Password" });
  await expect(large).toBeVisible();
  // The view opens covered; the value is read only when its own Reveal is pressed.
  expect(await takeReveals(page)).toEqual([]);
  await large.getByRole("button", { name: "Reveal" }).click();
  await expect(large.locator(".ui-field-cell").first()).toBeVisible();
  expect(await takeReveals(page)).toEqual(["password"]);
  await page.keyboard.press("Escape");
  await expect(large).toHaveCount(0);
  await page.getByRole("button", { name: "Hide", exact: true }).click();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Value of Password")).toHaveValue("example-bank-9f2c");
  expect(await takeReveals(page)).toEqual(["password"]);
  await page.getByRole("button", { name: "Cancel" }).click();
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
});

test("a one-time code reads its setup key to make the code, and no other secret of the item is read (#830, P1-1)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await expect(fieldRow(page, "One-time code").locator(".ui-field-code")).toHaveText(/^\d{3}\s\d{3}$/);
  const read = await takeReveals(page);
  expect(read.length).toBeGreaterThan(0);
  expect(new Set(read)).toEqual(new Set(["totp"]));
  expect(await pageMarkup(page)).not.toContain("EXAMPLESEEDJBSWY3DPEHPK3PXPMAILX");
});

test("a value that cannot be read reveals nothing and refuses Edit, so no secret is saved as empty (#830, P1-1)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failReveals(true));
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Value of Password")).toHaveCount(0);
  await expect(page.getByText("Couldn’t read this secret. Try again.").first()).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failReveals(false));
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Value of Password")).toHaveValue("example-bank-9f2c");
});

test("Unlock is unavailable while its passkey prompt is open, and a second press asks nothing more (#830, P1-4)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink&secrets=locked#/secrets/vault/personal/bank");
  const unlock = page.locator(".ui-window-action[data-action='unlock']");
  await expect(unlock).toBeVisible({ timeout: 20_000 });
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.holdUnlock(true));
  await unlock.click();
  await expect(unlock).toBeDisabled();
  // A key press reaches the action even where a renderer cannot disable it: it must still ask nothing more.
  await unlock.evaluate((button) => (button as HTMLButtonElement).disabled = false);
  await unlock.click();
  expect(await page.evaluate(() => window.__tracerSecretsPreviewDouble!.unlockCalls())).toBe(1);
  await page.screenshot({ path: test.info().outputPath("unlock-in-progress.png") });
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.holdUnlock(false));
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
});

test("Edit keeps every secret masked: a one-time code's setup key is a password input too (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Setup key of One-time code")).toHaveAttribute("type", "password");
  await expect(page.getByLabel("Value of Password")).toHaveAttribute("type", "password");
  await expect(page.getByLabel("Value of Username")).toHaveAttribute("type", "text");
});

test("every QR view of a one-time code asks for Reveal again; revealing one leaves its setup key masked elsewhere (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  const view = page.getByRole("dialog", { name: "QR code: One-time code" });
  await fieldAction(page, "One-time code", "Show as QR");
  await view.getByRole("button", { name: "Reveal" }).click();
  await expect(view.locator(".ui-field-qr svg path")).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(view).toHaveCount(0);
  await fieldAction(page, "One-time code", "Show as QR");
  await expect(view.getByText("A QR code shows this to any camera")).toBeVisible();
  await expect(view.locator(".ui-field-qr")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Setup key of One-time code")).toHaveAttribute("type", "password");
});

test("when the vaults stop being ready the item page empties and closes its view, and comes back masked (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await fieldAction(page, "Password", "Show large");
  await expect(page.getByRole("dialog", { name: "Large text: Password" }).locator(".ui-field-cell").first()).toBeVisible();
  // The preview source keeps its vaults in memory whatever its status, the hard case: only the status says they are gone.
  for (const status of ["error", "loading"] as const) {
    await page.evaluate((next) => window.__tracerSecretsPreviewDouble!.setStatus(next), status);
    await expect(page.locator(".ui-field-view")).toHaveCount(0);
    await expect(page.locator(".ui-fields .ui-field")).toHaveCount(0);
    expect(await pageMarkup(page)).not.toContain("example-mail-9f2c");
  }
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("ready"));
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  expect(await pageMarkup(page)).not.toContain("example-mail-9f2c");
});

test("when the vaults become unavailable the Secrets windows close and the sidebar drops Secrets, with no unavailable page (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  // Each window is a region named by its place: "Secrets, Personal" (the vault) and "Personal, Mail" (the item).
  const secretsWindows = page.getByRole("region", { name: /^(Secrets|Personal), / });
  const sidebarSecrets = page.locator(".sh-sidebar").getByRole("treeitem", { name: "Secrets", exact: true });
  await expect(secretsWindows).toHaveCount(2);
  await expect(sidebarSecrets).toHaveCount(1);
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("unavailable"));
  await expect(secretsWindows).toHaveCount(0);
  await expect(sidebarSecrets).toHaveCount(0);
  await expect(page.getByText("not available", { exact: false })).toHaveCount(0);
  await expect(page.getByText("This secret is unavailable.")).toHaveCount(0);
});

test("a person left in Secrets when it becomes unavailable lands in Console, never on an empty Secrets page, and a later link does too (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets");
  await expect(page.getByRole("region", { name: "Secrets", exact: true })).toBeVisible();
  const depth = await page.evaluate(() => history.length);
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("unavailable"));
  await expect.poll(() => page.evaluate(() => location.hash)).toMatch(/^#\/console/);
  await expect(page.getByText("No windows here.")).toBeHidden();
  // The move replaced the address: Back has no Secrets entry to return to.
  expect(await page.evaluate(() => history.length)).toBe(depth);
  // A link to Secrets afterwards (typed, or from another page) is left the same way.
  await page.evaluate(() => { location.hash = "#/secrets"; });
  await expect.poll(() => page.evaluate(() => location.hash)).toMatch(/^#\/console/);
  await expect(page.getByText("No windows here.")).toBeHidden();
  await expect(page.getByRole("button", { name: "Open the default windows" })).toBeHidden();
});

/** The browser's history length and the shell's own depth (what its Back gesture reads: none at 0). */
const historyDepth = (page: Page) => page.evaluate(() => ({ length: history.length, shell: (history.state as { shellDepth?: number } | null)?.shellDepth ?? 0 }));

for (const hash of ["#/secrets/vault/personal", "#/secrets/vault/personal/mail"]) {
  test(`a link to ${hash} lands in Console with no history entry when Secrets turns unavailable later (#830)`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await open(page, hash);
    await expect(page.getByRole("region", { name: /^(Secrets|Personal), / }).first()).toBeVisible();
    const before = await historyDepth(page);
    expect(before.shell).toBe(0);
    await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("unavailable"));
    await expect.poll(() => page.evaluate(() => location.hash)).toMatch(/^#\/console/);
    // The automatic closes and the move replace the address; nothing is left for Back to return to.
    expect(await historyDepth(page)).toEqual(before);
    await expect(page.getByText("No windows here.")).toBeHidden();
  });

  test(`a link to ${hash} while Secrets is already unavailable lands in Console with no history entry (#830)`, async ({ page }) => {
    await page.setViewportSize({ width: 393, height: 852 });
    await page.goto("about:blank");
    const blank = await page.evaluate(() => history.length);
    await page.request.post("/__mock/reset");
    await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink&secrets=unavailable${hash}`);
    await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
    await expect.poll(() => page.evaluate(() => location.hash)).toMatch(/^#\/console/);
    // The page load is the only new entry: the move to Console replaced the link instead of pushing past it.
    expect(await historyDepth(page)).toEqual({ length: blank + 1, shell: 0 });
    await expect(page.getByText("No windows here.")).toBeHidden();
    await expect(page.getByRole("region", { name: /^(Secrets|Personal), / })).toHaveCount(0);
  });
}

test("a view already fading out goes at once when the vaults lock (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await fieldAction(page, "Password", "Show large");
  await expect(page.locator(".ui-field-view")).toBeVisible();
  // Close starts a pointer fade; the lock lands during it and must not wait for the fade to take the view away.
  const left = await page.locator(".ui-field-view-close").evaluate((close) => {
    (close as HTMLElement).click();
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    return document.querySelectorAll(".ui-field-view").length;
  });
  expect(left).toBe(0);
});

test("a lock during an edit draws nothing of the item again, not even its one-time code (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Value of Username")).toBeVisible();
  // Every one-time code drawn imports its key: an import after the lock means the locked item was drawn again.
  const imports = await page.evaluate(() => {
    const subtle = crypto.subtle;
    const importKey = subtle.importKey.bind(subtle);
    let count = 0;
    subtle.importKey = ((...args: Parameters<SubtleCrypto["importKey"]>) => { count += 1; return importKey(...args); }) as SubtleCrypto["importKey"];
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    return count;
  });
  expect(imports).toBe(0);
  await expect(page.locator(".ui-fields .ui-field")).toHaveCount(0);
  // The bar is never drawn on a wide screen, so its own attribute is what says the page left the edit.
  await expect(page.locator(".sh-edit-bar")).toHaveAttribute("hidden", "");
});

test("a vault's page drops the vault's name from its title and heading when the vaults lock (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  const region = page.getByRole("region", { name: /Personal/ }).first();
  await expect(region.getByRole("heading", { name: "Personal" })).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  // The source still holds the vaults in memory; only the status says they are gone, so the page must read it.
  await expect(page.getByRole("heading", { name: "Personal" })).toHaveCount(0);
  expect(await page.title()).not.toContain("Personal");
});

test("a keyboard-opened Add field menu closed by a lock does not move the focus to Add field (#830)", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.locator(".ui-field-add").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menuitem").first()).toBeFocused();
  // A close of ours is not the person dismissing the menu: Add field must not take the focus on the way out.
  const focused = await page.locator(".ui-field-add").evaluate((add) => {
    let count = 0;
    add.addEventListener("focus", () => { count += 1; });
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    return count;
  });
  expect(focused).toBe(0);
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("an open field menu closes when the vaults stop being ready, so it cannot copy or show a locked secret (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  const row = fieldRow(page, "Password");
  await row.hover();
  await row.getByRole("button", { name: "Actions for Password" }).click();
  await expect(page.getByRole("menuitem", { name: "Copy", exact: true })).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  await expect(page.locator(".ui-fields .ui-field")).toHaveCount(0);
  // The menu floats over the stage, outside the list: it must go with the item, not keep the locked field's actions.
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("an open item menu in a vault's list closes when the vaults stop being ready (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  await shown(page).getByText("Mail", { exact: true }).first().click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  // The list empties; its floating menu must go too, or "Copy password" still copies the locked item's password.
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("an item menu asked for in the same moment the vaults lock never opens (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  const mail = shown(page).getByText("Mail", { exact: true }).first();
  // Open and close one menu first, so the menu's code is loaded and the race below is only its promise turn.
  await mail.click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem")).toHaveCount(0);
  await mail.evaluate(async (label) => {
    const box = label.getBoundingClientRect();
    label.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true, clientX: box.left + 4, clientY: box.top + 4 }));
    // The lock lands before the menu's code has answered: the menu must not open afterwards over an emptied list.
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    for (let frame = 0; frame < 3; frame += 1) await new Promise((done) => requestAnimationFrame(done));
  });
  await expect(page.locator(".ui-window-menu")).toHaveCount(0);
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("an item menu opened twice on the same row still closes when the vaults stop being ready (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  const mail = shown(page).getByText("Mail", { exact: true }).first();
  await mail.click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
  const first = await page.locator(".ui-window-menu").elementHandle();
  // A second right-click on the same row: the first menu fades out while the second opens.
  await mail.click({ button: "right" });
  // The second menu's code arrives a promise turn after the click, so a count of one can still be the first menu fading.
  // Wait for that first menu to leave the page; then only the second is left.
  await first!.waitForElementState("hidden");
  await expect(page.locator(".ui-window-menu")).toHaveCount(1);
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("a long press cut short by a lock does not close a menu opened afterwards (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  const mail = shown(page).getByText("Mail", { exact: true }).first();
  // A finger goes down on Mail and the vaults lock and come back before the long press is due: the list is drawn anew.
  await mail.evaluate((label) => {
    const box = label.getBoundingClientRect();
    label.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, pointerId: 7, pointerType: "touch", isPrimary: true, clientX: box.left + 4, clientY: box.top + 4 }));
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    window.__tracerSecretsPreviewDouble!.setStatus("ready");
  });
  await mail.click({ button: "right" });
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
  // sleep: let the old press's 480 ms long-press timer come due; nothing on the page marks that moment.
  await page.waitForTimeout(700);
  await expect(page.getByRole("menuitem", { name: "Copy password" })).toBeVisible();
});

test("the Add field menu closes when the vaults stop being ready (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.locator(".ui-field-add").click();
  await expect(page.getByRole("menuitem").first()).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  await expect(page.locator(".ui-fields .ui-field")).toHaveCount(0);
  // The menu floats over the stage, outside the item: its rows would add a field to an item that is gone.
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("an Add field menu asked for in the same moment the vaults lock never opens (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  // Open and close the menu once, so its code is loaded and the race below is only its promise turn.
  await page.locator(".ui-field-add").click();
  await expect(page.getByRole("menuitem").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem")).toHaveCount(0);
  await page.locator(".ui-field-add").evaluate(async (add) => {
    (add as HTMLElement).click();
    window.__tracerSecretsPreviewDouble!.setStatus("error");
    for (let frame = 0; frame < 3; frame += 1) await new Promise((done) => requestAnimationFrame(done));
  });
  await expect(page.getByRole("menuitem")).toHaveCount(0);
});

test("a field type picked from the Add field menu with a pointer leaves the focus in the new field's name (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.locator(".ui-field-add").click();
  await page.getByRole("menuitem").first().click();
  // The menu fades out after the pick; once it is gone, the focus must still be where the pick put it.
  await expect(page.locator(".ui-window-menu")).toHaveCount(0);
  await expect(page.getByLabel("Field name").last()).toBeFocused();
});

test("on a phone, a field type picked from the Add field sheet leaves the focus in the new field's name (#830)", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const page = await context.newPage();
  await open(page, "#/secrets/vault/personal/bank");
  await fieldRow(page, "Username").getByRole("button", { name: "Actions for Username" }).tap();
  await page.getByRole("menuitem", { name: "Edit", exact: true }).tap();
  await page.locator(".ui-field-add").tap();
  await page.locator(".ui-field-types").getByRole("menuitem").first().tap();
  // The sheet slides away after the pick; once it is gone, the focus must still be where the pick put it.
  await expect(page.locator(".ui-field-types")).toHaveCount(0);
  await expect(page.getByLabel("Field name").last()).toBeFocused();
  await context.close();
});

test("on a phone, the Add field sheet closes when the vaults stop being ready (#830)", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const page = await context.newPage();
  await open(page, "#/secrets/vault/personal/bank");
  await fieldRow(page, "Username").getByRole("button", { name: "Actions for Username" }).tap();
  await page.getByRole("menuitem", { name: "Edit", exact: true }).tap();
  await page.locator(".ui-field-add").tap();
  await expect(page.locator(".ui-field-types").getByRole("menuitem").first()).toBeVisible();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.setStatus("error"));
  await expect(page.locator(".ui-fields .ui-field")).toHaveCount(0);
  await expect(page.locator(".ui-field-types")).toHaveCount(0);
  await context.close();
});

test("a save that lands after its window closed draws nothing, so no one-time code keeps working (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await expect(fieldRow(page, "One-time code")).toBeVisible();
  // Every one-time code drawn imports its key: counting the imports shows whether anything was drawn after the close.
  await page.evaluate(() => {
    const subtle = crypto.subtle;
    const importKey = subtle.importKey.bind(subtle);
    const counter = window as unknown as { __importKeys: number };
    counter.__importKeys = 0;
    subtle.importKey = ((...args: Parameters<SubtleCrypto["importKey"]>) => { counter.__importKeys += 1; return importKey(...args); }) as SubtleCrypto["importKey"];
    window.__tracerSecretsPreviewDouble!.holdSaves(true);
  });
  const toasts = await recordToasts(page);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Value of Username").fill("held-save");
  await page.keyboard.press("Enter");
  await page.getByRole("region", { name: "Personal, Mail" }).getByRole("button", { name: "Close", exact: true }).first().click();
  await expect(page.locator(".ui-fields")).toHaveCount(0);
  await page.evaluate(async () => {
    (window as unknown as { __importKeys: number }).__importKeys = 0;
    window.__tracerSecretsPreviewDouble!.holdSaves(false);
    for (let frame = 0; frame < 6; frame += 1) await new Promise((done) => requestAnimationFrame(done));
  });
  // The save was kept, and says so; the closed page is not drawn again.
  await expect.poll(toasts.seen).toContain("Saved. The old version is in the history.");
  expect(await page.evaluate(() => (window as unknown as { __importKeys: number }).__importKeys)).toBe(0);
});

/** The middle dot, named by its code point so this file has none: the owner's rule is that no screen writes one. */
const MIDDLE_DOT = "\u00b7";

/** The middle-dot count of everything a person can read on the page: its text, and the labels, titles and tips set in attributes. */
const dotsOnPage = (page: Page): Promise<number> => page.evaluate((dot) => {
  const attributes = [...document.querySelectorAll("[aria-label],[title],[data-tip]")].map((e) => [e.getAttribute("aria-label"), e.getAttribute("title"), e.getAttribute("data-tip")].join(" "));
  return [document.body.innerText, ...attributes].join("\n").split(dot).length - 1;
}, MIDDLE_DOT);

test("no Secrets page writes a middle dot (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  for (const hash of ["#/secrets", "#/secrets/vault/personal", "#/secrets/vault/personal/mail", "#/secrets/vault/personal/wifi", "#/secrets/vault/servers/api-keys"]) {
    await open(page, hash);
    await expect(page.locator(".sh-root .sh-h1:visible").first()).toBeVisible();
    expect(await dotsOnPage(page), hash).toBe(0);
  }
});

test("Show large draws a space as a small bracket, not as a dot character (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await fieldAction(page, "Recovery phone", "Show large");
  const view = page.getByRole("dialog", { name: "Large text: Recovery phone" });
  const spaces = view.locator(".ui-field-cell[data-kind=\"space\"] .ui-field-char");
  await expect(spaces).toHaveCount(3);
  for (const space of await spaces.all()) {
    // The cell's character is a no-break space, and the bracket is drawn by the stylesheet.
    expect(await space.evaluate((e) => e.textContent)).toBe("\u00a0");
    expect(await space.evaluate((e) => getComputedStyle(e, "::after").borderBottomWidth)).toBe("2px");
  }
  expect(await dotsOnPage(page)).toBe(0);
});

test("a file field's edit line names its size after a comma (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.locator(".ui-field-file-line")).toHaveText("mail-backup-codes.txt, 3.2 KB");
});

/** Deletes a field from its row menu and answers the row's question. */
async function deleteField(page: Page, name: string): Promise<void> {
  await fieldAction(page, name, "Delete field…");
  await page.locator(".ui-row-ask").getByRole("button", { name: "Delete", exact: true }).click();
}

/**
 * Starts writing down every toast message as it appears, so a test can tell which messages were ever shown: a toast that
 * left again on its own clock would pass a waiting `toHaveCount(0)`.
 */
async function recordToasts(page: Page): Promise<{ seen: () => Promise<string[]>; clear: () => Promise<void> }> {
  await page.evaluate(() => {
    const seen: string[] = [];
    (window as unknown as { __seenToasts: string[] }).__seenToasts = seen;
    new MutationObserver((changes) => {
      for (const change of changes) for (const node of change.addedNodes) {
        if (node instanceof Element) for (const message of node.matches(".ui-toast-message") ? [node] : node.querySelectorAll(".ui-toast-message")) seen.push(message.textContent ?? "");
      }
    }).observe(document.body, { childList: true, subtree: true });
  });
  return {
    seen: () => page.evaluate(() => (window as unknown as { __seenToasts: string[] }).__seenToasts.slice()),
    clear: () => page.evaluate(() => { (window as unknown as { __seenToasts: string[] }).__seenToasts.length = 0; }),
  };
}

test("a field deleted from its menu is reported only once it is stored; a refused delete keeps the row (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  const toasts = await recordToasts(page);
  const website = page.locator(".ui-field", { has: page.locator(".ui-kv-key", { hasText: "Website" }) });
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failSaves(true));
  await deleteField(page, "Website");
  await expect.poll(toasts.seen).toContain("Couldn’t save. Nothing changed.");
  expect(await toasts.seen()).toEqual(["Couldn’t save. Nothing changed."]);
  await expect(website).toHaveCount(1);
  await toasts.clear();
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failSaves(false));
  await deleteField(page, "Website");
  // One success, one message: the delete's own words, not a second "Saved" beside them.
  await expect(website).toHaveCount(0);
  await expect.poll(toasts.seen).toContain("Field deleted. The old version is in the history.");
  expect(await toasts.seen()).toEqual(["Field deleted. The old version is in the history."]);
});

/** The ids of the edit rows in order, with "Add field" last, as a person sees them. */
const fieldOrder = (page: Page) => page.locator(".ui-fields .ui-kv-rows > :not(.ui-item-name)").evaluateAll((rows) => rows.map((row) => (row as HTMLElement).dataset.id ?? row.className));

test("a refused save says why in the source's own words (#830, P2-3)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  const toasts = await recordToasts(page);
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failSaves(true, "This vault changed on another device. Nothing was saved here."));
  await deleteField(page, "Website");
  await expect.poll(toasts.seen).toContain("This vault changed on another device. Nothing was saved here.");
  expect(await toasts.seen()).not.toContain("Couldn’t save. Nothing changed.");
});

test("Copy from a list's item menu that cannot read the value says so and copies nothing (#830, P2-3)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await open(page, "#/secrets/vault/personal");
  const toasts = await recordToasts(page);
  await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failReveals(true));
  await shown(page).getByText("Mail", { exact: true }).first().click({ button: "right" });
  await page.getByRole("menuitem", { name: "Copy password" }).click();
  await expect.poll(toasts.seen).toContain("Couldn’t copy the password.");
  expect(errors).toEqual([]);
});

/** Tells the page it was hidden (another tab, the app switcher), or shown again, as the browser does with `visibilitychange`. */
const setTabHidden = (page: Page, hidden: boolean): Promise<void> => page.evaluate((on) => {
  Object.defineProperty(document, "visibilityState", { value: on ? "hidden" : "visible", configurable: true });
  Object.defineProperty(document, "hidden", { value: on, configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
}, hidden);
/** The tab hidden: see {@link setTabHidden}. */
const hideTab = (page: Page): Promise<void> => setTabHidden(page, true);

test("a revealed value is hidden again when the tab is hidden, and nothing of it stays in the page (#830, re-review P2-2)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(fieldRow(page, "Password")).toContainText("example-bank-9f2c");
  await hideTab(page);
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
  expect(await pageMarkup(page)).not.toContain("example-bank-9f2c");
  // Back on the tab: the item is masked and offers Reveal again; nothing locked.
  await setTabHidden(page, false);
  await expect(page.getByRole("button", { name: "Reveal", exact: true })).toBeVisible();
  await expect(fieldRow(page, "Password")).toContainText("••••••••");
});

for (const view of [
  { field: "Passphrase", hash: "#/secrets/vault/personal/wifi", action: "Show large", dialog: "Large text: Passphrase", value: "example-wifi-passphrase" },
  { field: "Passphrase", hash: "#/secrets/vault/personal/wifi", action: "Show as QR", dialog: "QR code: Passphrase", value: "example-wifi-passphrase" },
  { field: "One-time code", hash: "#/secrets/vault/personal/mail", action: "Show as QR", dialog: "QR code: One-time code", value: "EXAMPLESEEDJBSWY3DPEHPK3PXPMAILX" },
]) {
  test(`a tab hidden with ${view.action} open on ${view.field} closes the view, and nothing of the value stays in the page (#830, round-3 P2-1)`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await open(page, view.hash);
    await fieldAction(page, view.field, view.action);
    const dialog = page.getByRole("dialog", { name: view.dialog });
    await dialog.getByRole("button", { name: "Reveal" }).click();
    await expect(dialog.locator(view.action === "Show large" ? ".ui-field-cell" : ".ui-field-qr svg path").first()).toBeVisible();
    await hideTab(page);
    await expect(page.locator(".ui-field-view")).toHaveCount(0);
    await setTabHidden(page, false);
    expect(await page.content()).not.toContain(view.value);
    await expect(page.locator(".ui-field-view")).toHaveCount(0);
  });
}

test("a tab hidden mid-edit masks the revealed input again and keeps what was typed (#830, re-review P2-2)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  // Revealed before Edit, so the edit shows the value in the clear.
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const value = page.getByLabel("Value of Password");
  await expect(value).toHaveAttribute("type", "text");
  await value.fill("typed-but-not-saved");
  await hideTab(page);
  await expect(page.getByLabel("Value of Password")).toHaveAttribute("type", "password");
  await expect(page.getByLabel("Value of Password")).toHaveValue("typed-but-not-saved");
});

/** Opens `hash` with Secrets locked on this device, so its Unlock is on screen. */
async function openLocked(page: Page, hash: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink&secrets=locked${hash}`);
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
}

for (const where of [
  // Scoped to the Secrets region: Settings also has an Unlock window (#830, D503), whose sidebar leaf has the same name.
  { name: "the list's Unlock", hash: "#/secrets", unlock: (page: Page) => page.getByRole("region", { name: "Secrets" }).getByRole("button", { name: "Unlock", exact: true }) },
  { name: "an item page's Unlock", hash: "#/secrets/vault/personal/bank", unlock: (page: Page) => page.locator(".ui-window-action[data-action='unlock']") },
]) {
  test(`${where.name} says why it was refused, in the refusal's own words, and else that Secrets stay locked (#830, re-review P3-5)`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await openLocked(page, where.hash);
    const unlock = where.unlock(page);
    await expect(unlock).toBeVisible({ timeout: 20_000 });
    const toasts = await recordToasts(page);
    await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failUnlocks(true, "Secrets couldn’t start. Check your connection and try again."));
    await unlock.click();
    await expect.poll(toasts.seen).toContain("Secrets couldn’t start. Check your connection and try again.");
    await toasts.clear();
    // A refusal whose words are not for the person keeps the plain fallback.
    await page.evaluate(() => window.__tracerSecretsPreviewDouble!.failUnlocks(true));
    await expect(unlock).toBeEnabled();
    await unlock.click();
    await expect.poll(toasts.seen).toContain("Secrets stay locked.");
    expect(await toasts.seen()).not.toContain("The preview refused this unlock.");
  });
}

/** Changes one field of the bank login as another device's write would, through the preview double. */
async function writeElsewhere(page: Page, fieldId: string, change: { type?: string; value?: string }): Promise<void> {
  await page.evaluate(({ fieldId, change }) => {
    window.__tracerSecretsPreviewDouble!.writeElsewhere("personal", "bank", fieldId, change as never);
  }, { fieldId, change });
}

test("a revealed hidden field that becomes a one-time code keeps its setup key masked (#830, re-review P2-4)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(shown(page).getByText("example-bank-9f2c")).toBeVisible();
  await writeElsewhere(page, "password", { type: "otp", value: "EXAMPLESEEDJBSWY3DPEHPK3PXPBANKX" });
  await expect(shown(page).getByText("example-bank-9f2c")).toHaveCount(0);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(page.getByLabel("Setup key of Password")).toHaveAttribute("type", "password");
});

test("a revealed hidden field that becomes text and then hidden again comes back masked (#830, re-review P2-4)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Reveal", exact: true }).click();
  await expect(shown(page).getByText("example-bank-9f2c")).toBeVisible();
  await writeElsewhere(page, "password", { type: "text", value: "plain-words" });
  await expect(shown(page).getByText("plain-words")).toBeVisible();
  await writeElsewhere(page, "password", { type: "hidden", value: "example-bank-new-7d1e" });
  const item = shown(page).filter({ hasText: "Password" }).last();
  await expect(item.getByText("••••••••")).toBeVisible();
  await expect(item.getByText("example-bank-9f2c")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reveal", exact: true })).toBeVisible();
});

test("dragging a field by its title to the last place puts it last, still above Add field (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  // No drag handle: the title itself is the thing to hold.
  await expect(page.getByRole("button", { name: /^Move / })).toHaveCount(0);
  const title = (await page.locator(".ui-field-edit[data-id=user] .ui-field-name").boundingBox())!;
  const add = (await page.locator(".ui-field-add").boundingBox())!;
  await page.mouse.move(title.x + title.width / 2, title.y + title.height / 2);
  await page.mouse.down();
  // Well past the last row: the drag stops at the last place.
  await page.mouse.move(title.x + title.width / 2, add.y + add.height * 3, { steps: 8 });
  await expect(page.locator(".ui-field-edit[data-dragging]")).toHaveCount(1);
  await page.mouse.up();
  await expect.poll(() => fieldOrder(page)).toEqual(["password", "site", "user", expect.stringContaining("ui-field-add")]);
  await page.keyboard.press("Escape");
});

test("dragging a field by the empty space in its row moves it, and a press on its value does not (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  // The row's own padding, left of the title, is empty space.
  const row = (await page.locator(".ui-field-edit[data-id=user]").boundingBox())!;
  const rows = await page.locator(".ui-field-edit").evaluateAll((all) => all.map((entry) => entry.getBoundingClientRect().height));
  await page.mouse.move(row.x + 3, row.y + row.height / 2);
  await page.mouse.down();
  await page.mouse.move(row.x + 3, row.y + row.height / 2 + rows[0]! * 1.2, { steps: 8 });
  await page.mouse.up();
  await expect.poll(() => fieldOrder(page)).toEqual(["password", "user", "site", expect.stringContaining("ui-field-add")]);
  // Dragging inside a value selects its text and leaves the order alone.
  const value = (await page.getByLabel("Value of Username").boundingBox())!;
  await page.mouse.move(value.x + 6, value.y + value.height / 2);
  await page.mouse.down();
  await page.mouse.move(value.x + 6, value.y + value.height / 2 + 120, { steps: 8 });
  await page.mouse.up();
  expect(await fieldOrder(page)).toEqual(["password", "user", "site", expect.stringContaining("ui-field-add")]);
  await page.keyboard.press("Escape");
});

test("a click on a field's title with no movement edits it, and Alt with an arrow moves the row (#830, D495)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/bank");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const title = page.locator(".ui-field-edit[data-id=site] .ui-field-name");
  await title.click();
  await expect(title).toBeFocused();
  expect(await fieldOrder(page)).toEqual(["user", "password", "site", expect.stringContaining("ui-field-add")]);
  await page.keyboard.press("Alt+ArrowUp");
  await expect.poll(() => fieldOrder(page)).toEqual(["user", "site", "password", expect.stringContaining("ui-field-add")]);
  await expect(title).toBeFocused();
  await page.keyboard.press("Alt+ArrowDown");
  await expect.poll(() => fieldOrder(page)).toEqual(["user", "password", "site", expect.stringContaining("ui-field-add")]);
  await page.keyboard.press("Escape");
});

test("a QR drawn while an older one still loads shows one code, not two (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await fieldAction(page, "One-time code", "Show as QR");
  const view = page.getByRole("dialog", { name: "QR code: One-time code" });
  // Reveal, lose the focus and come back in one task: the QR encoder is still loading for the first draw when the second
  // one starts, so both are in flight at once.
  await view.evaluate((root) => {
    const button = (label: string) => [...root.querySelectorAll("button")].find((entry) => entry.textContent === label)!;
    button("Reveal").click();
    window.dispatchEvent(new Event("blur"));
    button("Show again").click();
  });
  await expect(view.locator(".ui-field-qr").first()).toBeVisible();
  // Both loads have settled once a frame has passed after the first tile.
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  expect(await view.locator(".ui-field-qr").count()).toBe(1);
});

for (const width of [1440, 1000]) {
  test(`a deep link to an item opens its own vault's list beside it, at ${width} px (#830)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await open(page, "#/secrets/vault/personal/mail");
    await expect(shown(page).getByText("Recovery phone", { exact: true })).toBeVisible();
    // The list beside the item is the item's vault, with its rows: never a list with no vault in it.
    await expect(shown(page).getByText("Bank", { exact: true })).toBeVisible();
    await expect(page.getByText("This vault is unavailable.")).toHaveCount(0);
  });

  test(`a window opened from a list is scrolled fully into view, so its actions can be pressed, at ${width} px (#830)`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await open(page, "#/secrets");
    await shown(page).getByText("Personal", { exact: true }).first().click();
    await shown(page).getByText("Mail", { exact: true }).first().click();
    const item = page.locator(".sh-root .ui-window:visible", { hasText: "Recovery phone" });
    await expect(item).toBeVisible();
    // The strip's scroll may glide: wait for the window to come to rest inside the screen.
    await expect.poll(async () => item.evaluate((element) => {
      const box = element.getBoundingClientRect();
      return box.left >= -0.5 && box.right <= innerWidth + 0.5;
    })).toBe(true);
    // A person's press reaches Edit: no script click.
    await item.getByRole("button", { name: "Edit", exact: true }).click({ timeout: 5_000 });
    await expect(page.getByLabel("Value of Username")).toBeVisible();
  });
}

test("a note that takes its own lines keeps its label in the same column as the other labels (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  const left = async (name: string) => fieldRow(page, name).locator(".ui-kv-key").evaluate((key) => key.getBoundingClientRect().left);
  await expect(fieldRow(page, "Security notes")).toHaveAttribute("data-long", "");
  const label = await left("Username");
  expect(Math.abs((await left("Security notes")) - label)).toBeLessThanOrEqual(0.5);
  // The note's text starts under its label, at the same edge.
  const text = await fieldRow(page, "Security notes").locator(".ui-kv-value").evaluate((value) => value.getBoundingClientRect().left);
  expect(Math.abs(text - label)).toBeLessThanOrEqual(0.5);
});

for (const size of [{ width: 1440, height: 900, touch: false }, { width: 393, height: 852, touch: true }]) {
  // TASTE: a row that wraps keeps the space of its one-line form. The note's label sits as far below the row's top, and
  // its last line as far above the row's bottom, as a one-line row's label sits below its top.
  test(`at ${size.width} px a note that takes its own lines keeps a one-line row's space above its label and below its text (#830)`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, hasTouch: size.touch, isMobile: size.touch });
    const page = await context.newPage();
    await open(page, "#/secrets/vault/personal/mail");
    await expect(fieldRow(page, "Security notes")).toHaveAttribute("data-long", "");
    // Measured on the text, not the boxes: the label's text box carries its press tint's padding, so a box edge is not
    // where its line starts. Above = the row's top to the label's first line; below = the value's last line to the row's bottom.
    const gaps = (name: string) => fieldRow(page, name).evaluate((row) => {
      const lines = (element: Element) => { const range = document.createRange(); range.selectNodeContents(element); return [...range.getClientRects()].filter((rect) => rect.height > 0); };
      const box = row.getBoundingClientRect();
      const label = lines(row.querySelector(".ui-kv-key .ui-kv-text")!);
      const value = lines(row.querySelector(".ui-kv-value .ui-kv-text")!);
      return { above: label[0]!.top - box.top, below: box.bottom - value.at(-1)!.bottom, height: box.height };
    });
    const one = await gaps("Username");
    const note = await gaps("Security notes");
    expect(note.height, "the note is taller than a one-line row").toBeGreaterThan(one.height);
    expect(one.above, "a one-line row has space above its label").toBeGreaterThan(0);
    expect(Math.abs(note.above - one.above), `above: note ${JSON.stringify(note)}, one-line ${JSON.stringify(one)}`).toBeLessThanOrEqual(0.5);
    expect(Math.abs(note.below - one.below), `below: note ${JSON.stringify(note)}, one-line ${JSON.stringify(one)}`).toBeLessThanOrEqual(0.5);
    await context.close();
  });
}

test("the Add field menu near the bottom of its window shows every row inside the window and the screen (#830)", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const add = page.locator(".ui-field-add");
  // Add field at the window's lower edge: the room under it is far less than the menu.
  await add.evaluate((element) => element.scrollIntoView({ block: "end" }));
  await add.click();
  const menu = page.getByRole("menu", { name: "Add field" });
  await expect(menu.getByRole("menuitem").first()).toBeVisible();
  const box = await menu.evaluate((element) => {
    const own = element.getBoundingClientRect(), frame = element.closest(".ui-window")!.getBoundingClientRect();
    return { top: own.top, bottom: own.bottom, scroll: element.scrollHeight, client: element.clientHeight, frameTop: frame.top, frameBottom: frame.bottom, view: innerHeight };
  });
  // Every row is shown: the menu is not cut to a scrolling sliver.
  expect(box.scroll).toBeLessThanOrEqual(box.client + 1);
  expect(box.top).toBeGreaterThanOrEqual(box.frameTop);
  expect(box.bottom).toBeLessThanOrEqual(Math.min(box.frameBottom, box.view));
});

/** Records every scroll the window strip is asked for, with its behaviour, from now on. */
async function watchStripScrolls(page: Page): Promise<void> {
  await page.evaluate(() => {
    const strip = document.querySelector<HTMLElement>(".sh-window-strip")!;
    const calls: string[] = [];
    (window as unknown as { __stripScrolls: string[] }).__stripScrolls = calls;
    const own = strip.scrollTo.bind(strip);
    strip.scrollTo = ((options?: ScrollToOptions | number, y?: number) => {
      calls.push(typeof options === "object" ? String(options.behavior ?? "auto") : "auto");
      return typeof options === "object" ? own(options) : own(options ?? 0, y ?? 0);
    }) as typeof strip.scrollTo;
  });
}
/** The strip scrolls recorded since `watchStripScrolls`, each as its behaviour ("smooth", "instant" or "auto"). */
const stripScrolls = (page: Page) => page.evaluate(() => (window as unknown as { __stripScrolls: string[] }).__stripScrolls);
/** How far the window strip is scrolled sideways, in CSS pixels. */
const stripLeft = (page: Page) => page.locator(".sh-window-strip").evaluate((strip) => strip.scrollLeft);
/**
 * Whether the strip has come to rest: a column's left edge is at the strip's left edge (every rest is one, layout-geometry.ts).
 * A window can be whole on screen before the glide that brings it there ends, when the row has room after its last window
 * (#830), so "whole" alone does not mean the glide is over.
 */
const stripAtRest = (page: Page) => page.locator(".sh-window-strip").evaluate((strip) => {
  const left = strip.getBoundingClientRect().left;
  return [...strip.querySelectorAll<HTMLElement>(".sh-window-track > .sh-column")].some((column) => !column.hidden && Math.abs(column.getBoundingClientRect().left - left) <= 0.5);
});

test("a row chosen while its window is already in view does not move the strip (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 800 });
  await open(page, "#/secrets");
  await shown(page).getByText("Personal", { exact: true }).first().click();
  await shown(page).getByText("Mail", { exact: true }).first().click();
  const item = page.locator(".sh-root .ui-window:visible", { hasText: "Recovery phone" });
  await expect.poll(() => item.evaluate((element) => element.getBoundingClientRect().right <= innerWidth + 0.5)).toBe(true);
  await expect.poll(() => stripAtRest(page), { message: "the glide that showed the item is over" }).toBe(true);
  const before = await stripLeft(page);
  await watchStripScrolls(page);
  // The item window is whole on screen: choosing another row shows it in that same window, and the strip stays put.
  await shown(page).getByText("Bank", { exact: true }).first().click();
  await expect(shown(page).getByText("alex.demo@example.com", { exact: true }).last()).toBeVisible();
  expect(await stripScrolls(page)).toEqual([]);
  expect(await stripLeft(page)).toBe(before);
});

test("arrowing through a list reveals its choice without a smooth scroll (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1000, height: 800 });
  await open(page, "#/secrets");
  await shown(page).getByText("Personal", { exact: true }).first().click();
  await shown(page).getByText("Mail", { exact: true }).first().click();
  const item = page.locator(".sh-root .ui-window:visible", { hasText: "Recovery phone" });
  await expect.poll(() => item.evaluate((element) => element.getBoundingClientRect().right <= innerWidth + 0.5)).toBe(true);
  await expect.poll(() => stripAtRest(page), { message: "the glide that showed the item is over" }).toBe(true);
  // Back to the start of the row, so the item window is partly off screen and the next choice must be revealed.
  await page.locator(".sh-window-strip").evaluate((strip) => strip.scrollTo({ left: 0, behavior: "instant" }));
  await expect.poll(() => stripLeft(page)).toBe(0);
  await expect.poll(() => item.evaluate((element) => element.getBoundingClientRect().right > innerWidth + 0.5)).toBe(true);
  await watchStripScrolls(page);
  await page.keyboard.press("ArrowDown");
  const bank = page.locator(".sh-root .ui-window:visible", { has: page.locator(".ui-window-title", { hasText: "Bank" }) });
  await expect(bank).toBeVisible();
  // A key's result is shown at once (TASTE: keyboard actions never animate): revealed, never with a smooth scroll.
  await expect.poll(() => bank.evaluate((element) => element.getBoundingClientRect().right <= innerWidth + 0.5)).toBe(true);
  expect(await stripScrolls(page)).not.toContain("smooth");
});

/** The rows each visible list window draws with the selection fill, by window title, and the sidebar's lit row. */
async function choices(page: Page): Promise<{ lists: Record<string, string[]>; sidebar: string[] }> {
  return page.evaluate(() => {
    const lists: Record<string, string[]> = {};
    for (const frame of document.querySelectorAll<HTMLElement>(".sh-root .ui-window")) {
      if (!frame.checkVisibility() || !frame.querySelector(".ui-grouped-list")) continue;
      const title = frame.querySelector(".ui-window-title")?.textContent?.trim() ?? "";
      lists[title] = [...frame.querySelectorAll('.ui-grouped-list .ui-grouped-row[data-selected="true"]')].map((row) => row.querySelector(".ui-grouped-title")?.textContent?.trim() ?? "");
    }
    const sidebar = [...document.querySelectorAll(".sh-sidebar [aria-current]")].map((row) => row.textContent?.trim() ?? "");
    return { lists, sidebar };
  });
}

for (const theme of ["ink", "paper"] as const) {
  test(`moving between items of two vaults by address keeps one list, its open item chosen, and the vault lit (${theme}, #830)`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await open(page, "#/secrets/vault/personal/mail", theme);
    await expect(shown(page).getByText("Recovery phone", { exact: true })).toBeVisible();
    const titles = () => page.locator(".sh-root .ui-window:visible .ui-window-title").allTextContents();
    await page.evaluate(() => { location.hash = "#/secrets/vault/team/dns"; });
    await expect(shown(page).getByText("ops@example.com", { exact: true }).last()).toBeVisible();
    await expect.poll(titles).toEqual(["Secrets → Team", "Team → DNS account"]);
    // The list lights the item open beside it, and only that one, and the sidebar lights the vault, not the section.
    await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets → Team": ["DNS account"] }, sidebar: ["Team"] });
    await page.goBack();
    await expect(shown(page).getByText("Recovery phone", { exact: true })).toBeVisible();
    await expect.poll(titles).toEqual(["Secrets → Personal", "Personal → Mail"]);
    await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets → Personal": ["Mail"] }, sidebar: ["Personal"] });
  });
}

test("a deep link to an item that is not its vault's first lights that item and its vault (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/team/dns");
  await expect(shown(page).getByText("ops@example.com", { exact: true }).last()).toBeVisible();
  await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets → Team": ["DNS account"] }, sidebar: ["Team"] });
  // Back within one vault moves the light with the item, though the list window stays.
  await page.evaluate(() => { location.hash = "#/secrets/vault/team/oncall"; });
  await page.goBack();
  await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets → Team": ["DNS account"] }, sidebar: ["Team"] });
});

/** The title of the row in each visible list that holds the keys' tab stop (the roving `tabindex="0"`). */
async function tabStops(page: Page): Promise<string[]> {
  return page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-root .ui-window .ui-grouped-list .ui-grouped-row")]
    .filter((row) => row.checkVisibility() && (row.firstElementChild as HTMLElement | null)?.tabIndex === 0)
    .map((row) => row.querySelector(".ui-grouped-title")?.textContent?.trim() ?? ""));
}

test("on a phone, Back from an item leaves no row filled and the keys on the row it came from (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 852 });
  // From the list, so Back has a list to return to: a deep link straight to an item pushes no list entry on a phone.
  await open(page, "#/secrets/vault/personal");
  await shown(page).getByText("Bank", { exact: true }).click();
  await expect(page).toHaveURL(/#\/secrets\/vault\/personal\/bank$/);
  await page.evaluate(() => { location.hash = "#/secrets/vault/team/dns"; });
  await expect(shown(page).getByText("ops@example.com", { exact: true }).last()).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/#\/secrets\/vault\/personal\/bank$/);
  await page.goBack();
  await expect(page).toHaveURL(/#\/secrets\/vault\/personal$/);
  await expect(shown(page).getByText("Mail", { exact: true })).toBeVisible();
  // Nothing is open beside the list, so no row carries the selection fill (TASTE "One selection mark"); an empty page fails here too.
  await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets → Personal": [] }, sidebar: ["Personal"] });
  // The keys rest on the row the person came back from, so Tab and the arrows go on from there.
  await expect.poll(() => tabStops(page)).toEqual(["Bank"]);
});

test("closing the item beside a list leaves no row filled and the keys on that row (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal");
  await shown(page).getByText("Bank", { exact: true }).click();
  // The vaults list beside it keeps Personal lit throughout: its choice, the Personal list, stays open.
  await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets": ["Personal"], "Secrets → Personal": ["Bank"] }, sidebar: ["Personal"] });
  const item = page.locator(".sh-root .ui-window:visible", { has: page.locator(".ui-window-title", { hasText: "Bank" }) });
  await item.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.locator(".sh-root .ui-window:visible .ui-window-title")).toHaveText(["Secrets", "Secrets → Personal"]);
  await expect.poll(() => choices(page)).toEqual({ lists: { "Secrets": ["Personal"], "Secrets → Personal": [] }, sidebar: ["Personal"] });
  await expect.poll(() => tabStops(page)).toEqual(["Personal", "Bank"]);
});

test("a hovered row still tints, and an arrow key marks the next row in its first frame (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  const row = (title: string) => page.locator(".sh-root .ui-window:visible .ui-grouped-row", { has: page.locator(".ui-grouped-title", { hasText: title }) }).first();
  await expect(row("Mail")).toHaveAttribute("data-selected", "true");
  // The pointer's hover tint is untouched: a row that is not open turns the hover colour, not the selection fill.
  const fill = await row("Mail").evaluate((element) => getComputedStyle(element).backgroundColor);
  await row("Forge").hover();
  await expect.poll(() => row("Forge").evaluate((element) => getComputedStyle(element).backgroundColor)).not.toMatch(/rgba\(0, 0, 0, 0\)/);
  expect(await row("Forge").evaluate((element) => getComputedStyle(element).backgroundColor)).not.toBe(fill);
  await page.mouse.move(1430, 890);
  // A key's choice opens beside at once, and its row is marked in the first frame after the key, not after the window opens.
  // (The fill colour itself still fades in on the shared row transition, as it did before this change; reported on #830.)
  await row("Mail").locator(".ui-grouped-leaf").focus();
  await page.keyboard.press("ArrowDown");
  const after = await row("Bank").evaluate((bank) => new Promise<string | undefined>((done) => requestAnimationFrame(() => done(bank.dataset.selected))));
  expect(after).toBe("true");
  await expect(row("Mail")).toHaveAttribute("data-selected", "false");
});


test("a menu that opens above its anchor grows from the anchor's side (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/secrets/vault/personal/mail");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const add = page.locator(".ui-field-add");
  await add.evaluate((element) => element.scrollIntoView({ block: "end" }));
  // The open motion is read where it ends up, not after it has run: on a loaded host 200 ms is gone before a read comes back.
  await page.evaluate(() => {
    const motions = new Map<Element, Animation>();
    (window as unknown as { popoverMotions: Map<Element, Animation> }).popoverMotions = motions;
    const animate = Element.prototype.animate;
    Element.prototype.animate = function (this: Element, ...args: Parameters<Element["animate"]>) {
      const animation = animate.apply(this, args);
      if (this.classList.contains("ui-anchored-popover") && !motions.has(this)) { animation.pause(); motions.set(this, animation); }
      return animation;
    };
  });
  await add.click();
  const menu = page.getByRole("menu", { name: "Add field" });
  await expect(menu.getByRole("menuitem").first()).toBeAttached();
  const placed = await menu.evaluate((element) => {
    const anchor = document.querySelector(".ui-field-add")!.getBoundingClientRect();
    const popover = element.closest(".ui-anchored-popover") ?? element;
    const motion = (window as unknown as { popoverMotions: Map<Element, Animation> }).popoverMotions.get(popover);
    const start = String((motion?.effect as KeyframeEffect | undefined)?.getKeyframes()[0]?.transform ?? "");
    motion?.finish();
    return { above: popover.getBoundingClientRect().bottom <= anchor.top, start };
  });
  expect(placed.above).toBe(true);
  // Above its anchor, it starts a little lower (toward the anchor) and rises into place.
  expect(placed.start).toMatch(/translateY\(4px\)/);
});

for (const width of [393, 320]) {
  // A save on a phone announces itself with the shared toast; the toast must sit above the window bar, never across it.
  test(`on a ${width} px phone, the Saved toast stays clear of the window bar and its title (#830)`, async ({ browser }) => {
    const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width, height: 852 } });
    const page = await context.newPage();
    await open(page, "#/secrets/vault/personal/forge");
    await fieldRow(page, "Username").getByRole("button", { name: "Actions for Username" }).tap();
    await page.getByRole("menuitem", { name: "Edit", exact: true }).tap();
    await page.getByLabel("Value of Username").fill("phone-edit");
    await page.locator(".sh-edit-bar").getByRole("button", { name: "Save" }).tap();
    const toast = page.locator(".ui-toast", { hasText: "Saved." }).first();
    await expect(toast).toBeVisible();
    const title = page.locator(".sh-accessory .sh-dock-name");
    await expect(title).toBeVisible();
    // Read once the toast has settled, so the boxes are its resting place rather than a frame of its entrance.
    await expect.poll(() => toast.evaluate((element) => element.getAnimations({ subtree: true }).filter((animation) => animation.playState === "running").length)).toBe(0);
    const [note, name, bar] = await Promise.all([toast.boundingBox(), title.boundingBox(), page.locator(".sh-accessory").boundingBox()]);
    const meets = (a: NonNullable<typeof note>, b: NonNullable<typeof note>) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
    expect(meets(note!, name!), `toast ${JSON.stringify(note)} over title ${JSON.stringify(name)}`).toBe(false);
    expect(meets(note!, bar!), `toast ${JSON.stringify(note)} over window bar ${JSON.stringify(bar)}`).toBe(false);
    await context.close();
  });
}

test("while a new vault's name is typed the vaults list shows no selected row, and Escape gives it back (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  // A list fills a row only while that row's page is open beside it (D455), so a vault is open to start with.
  await open(page, "#/secrets/vault/personal");
  const rows = shown(page).locator(".ui-grouped-row[data-selected=\"true\"]").filter({ hasText: "Personal" });
  await expect(rows).toHaveCount(1);
  await page.getByRole("button", { name: "New vault" }).first().click();
  const name = page.getByLabel("Vault name");
  await expect(name).toBeFocused();
  // The name field is the page's one place of attention: a tinted vault row beside it would read as a second choice.
  await expect(rows).toHaveCount(0);
  await name.press("Escape");
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("Personal");
});

/**
 * Where the ink of a label starts, in CSS px below the top of its row: the first pixel row of `clip` (a screenshot of the label's
 * box, from its row's top) that differs clearly from the row's background. Ink, because an input lays its text out with its own
 * line box, so equal boxes alone do not prove the words sit at one height.
 */
async function inkTop(page: Page, clip: { x: number; y: number; width: number; height: number }): Promise<number> {
  const png = (await page.screenshot({ clip })).toString("base64");
  return page.evaluate(async ({ png, height }) => {
    const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${png}`)).blob());
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = canvas.getContext("2d")!;
    context.drawImage(bitmap, 0, 0);
    const { data, width } = context.getImageData(0, 0, bitmap.width, bitmap.height);
    const background = [data[0]!, data[1]!, data[2]!];
    for (let y = 0; y < bitmap.height; y++) {
      for (let x = 0; x < width; x++) {
        const at = (y * width + x) * 4;
        if (Math.max(...background.map((channel, index) => Math.abs(data[at + index]! - channel))) > 60) return (y * height) / bitmap.height;
      }
    }
    return Number.NaN;
  }, { png, height: clip.height });
}

test.describe("the edit rows line up (#830)", () => {
  // Three device pixels per CSS pixel, so the ink check below resolves a third of a pixel.
  test.use({ deviceScaleFactor: 3 });
  for (const width of [393, 1440]) {
    test(`delete icons on their field's centre line, one right edge, labels at one height, at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await open(page, "#/secrets/vault/personal/+new");
      await expect(page.locator(".ui-field-edit").first()).toBeVisible();
      // No focus ring or caret in a label.
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
      const rows = await page.evaluate(() => {
        const box = (element: Element) => element.getBoundingClientRect();
        const name = document.querySelector(".ui-kv-rows > .ui-item-name")!;
        const nameLabel = name.querySelector("label")!;
        const label = (row: Element, element: Element) => {
          const text = box(element), frame = box(row);
          // A field name is an input whose words start after its own inline padding; the clip starts where the words do.
          const inset = parseFloat(getComputedStyle(element).paddingLeft);
          return { top: text.top - frame.top, height: text.height, clip: { x: text.left + inset, y: frame.top, width: Math.min(60, text.width - inset), height: text.bottom - frame.top } };
        };
        return {
          name: { right: box(name.querySelector("input")!).right, label: label(name, nameLabel) },
          fields: [...document.querySelectorAll(".ui-field-edit")].map((row) => {
            const value = row.querySelector("input.ui-field-input:not(.ui-field-name)")!;
            const icon = row.querySelector(".ui-field-delete svg")!;
            return {
              id: (row as HTMLElement).dataset.id ?? "",
              right: box(value).right,
              iconOffCentre: (box(icon).top + box(icon).bottom) / 2 - (box(value).top + box(value).bottom) / 2,
              label: label(row, row.querySelector(".ui-field-name")!),
            };
          }),
        };
      });
      expect(rows.fields.length).toBeGreaterThanOrEqual(3);
      const nameInk = await inkTop(page, rows.name.label.clip);
      // Soft checks, so a failing run lists every misalignment, not only the first.
      for (const field of rows.fields) {
        // TASTE: an icon shares the centre line of what it acts on; here the value field, not the name and value together.
        expect.soft(Math.abs(field.iconOffCentre), `${field.id}: delete icon off its field's centre`).toBeLessThanOrEqual(0.5);
        // Every value field, the item's Name too, ends at one right edge.
        expect.soft(Math.abs(field.right - rows.name.right), `${field.id}: right edge against Name`).toBeLessThanOrEqual(0.5);
        // "Name" is laid out as a field name is: same distance from its row's top and same box, and its ink starts as low.
        expect.soft(Math.abs(field.label.top - rows.name.label.top), `${field.id}: label box top against Name`).toBeLessThanOrEqual(0.5);
        expect.soft(Math.abs(field.label.height - rows.name.label.height), `${field.id}: label box height against Name`).toBeLessThanOrEqual(0.5);
        expect.soft(Math.abs((await inkTop(page, field.label.clip)) - nameInk), `${field.id}: label ink top against Name`).toBeLessThanOrEqual(0.5);
      }
    });
  }
});

test.describe("a field's value stays beside its label or starts under it (#830)", () => {
  for (const width of [393, 1440]) {
    test(`short values trail on the label's line, long ones start at the label's left edge, at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      // Mail has short values only; API keys has a URL, an e-mail address and a file name too long to sit beside their labels.
      const rows: { id: string; wrapped: boolean; keyLeft: number; lineLefts: number[]; textRight: number; nextLeft: number; gap: number; moreRight: number; rowEnd: number }[] = [];
      for (const hash of ["#/secrets/vault/personal/mail", "#/secrets/vault/servers/api-keys"]) {
        await open(page, hash);
        await expect(page.locator(".ui-field").first()).toBeVisible();
        rows.push(...await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".ui-field:not([data-long])")].filter((row) => row.offsetParent).map((row) => {
          const box = (element: Element) => element.getBoundingClientRect();
          // A text's line boxes, as the reader sees them: one per drawn line.
          const lines = (element: Element) => { const range = document.createRange(); range.selectNodeContents(element); return [...range.getClientRects()]; };
          const key = lines(row.querySelector(".ui-kv-key .ui-kv-text")!);
          const value = row.querySelector(".ui-field-end > .ui-kv-value")!;
          const text = lines(value.querySelector(".ui-kv-text")!);
          const end = row.querySelector(".ui-field-end")!;
          return {
            id: row.dataset.id ?? "",
            wrapped: box(value).top >= Math.max(...key.map((line) => line.bottom)) - 0.5,
            keyLeft: key[0]!.left,
            lineLefts: [...new Set(text.map((line) => Math.round(line.top)))].map((top) => Math.min(...text.filter((line) => Math.round(line.top) === top).map((line) => line.left))),
            textRight: Math.max(...text.map((line) => line.right)),
            nextLeft: box(value.nextElementSibling!).left,
            gap: parseFloat(getComputedStyle(end).columnGap),
            moreRight: box(row.querySelector(".ui-field-more")!).right,
            rowEnd: box(row).right - parseFloat(getComputedStyle(row).paddingRight),
          };
        })));
      }
      expect(rows.filter((row) => row.wrapped).length, "some value is too long to sit beside its label").toBeGreaterThan(0);
      expect(rows.filter((row) => !row.wrapped).length, "some value sits beside its label").toBeGreaterThan(0);
      for (const row of rows) {
        // Every row's menu button ends at the row's content edge, wrapped or not.
        expect.soft(Math.abs(row.moreRight - row.rowEnd), `${row.id}: menu button at the row's end`).toBeLessThanOrEqual(0.5);
        if (row.wrapped) {
          // TASTE "Key/value rows": a value that needs more room starts on its own line at the left; every line starts there.
          for (const [index, left] of row.lineLefts.entries()) expect.soft(Math.abs(left - row.keyLeft), `${row.id}: value line ${index + 1} starts at the label's left edge`).toBeLessThanOrEqual(0.5);
        } else {
          // A value that fits trails at the right, against what follows it in the row.
          expect.soft(Math.abs(row.nextLeft - row.gap - row.textRight), `${row.id}: value ends at the right`).toBeLessThanOrEqual(0.5);
        }
      }
    });
  }
});

test("a file's size stays on one line beside its name (#830)", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 900 });
  await open(page, "#/secrets/vault/servers/api-keys");
  const size = page.locator('.ui-field[data-id="key-file"] .ui-field-file-size').filter({ visible: true }).first();
  await expect(size).toHaveText("1.7 KB");
  // Where the long file name ends depends on the width and the font, so sweep phone widths: at some of them the size lands
  // where a line ends. TASTE "Key/value rows": short values stay together, so "1.7" and "KB" always share one drawn line.
  const split: number[] = [];
  for (let width = 320; width <= 440; width += 2) {
    await page.setViewportSize({ width, height: 900 });
    const lines = await size.evaluate((element) => {
      const range = document.createRange();
      range.selectNodeContents(element);
      return new Set([...range.getClientRects()].map((line) => Math.round(line.top))).size;
    });
    if (lines > 1) split.push(width);
  }
  expect(split, "widths where the size is split over two lines").toEqual([]);
});

// A phone (touch: the 44 px menu button that made a wrapped value's line taller) and a desktop window.
for (const { width, touch } of [{ width: 393, touch: true }, { width: 1440, touch: false }]) test.describe("a wrapped field row is spaced like the others (#830)", () => {
  // Three device pixels per CSS pixel, so text boxes land on thirds and the checks resolve half a pixel.
  test.use({ deviceScaleFactor: 3, hasTouch: touch, isMobile: touch });
  {
    test(`a value under its label sits one row gap down, and its row has a one-line row's padding, at ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      type Row = { id: string; kind: "one-line" | "wrapped" | "note"; top: number; bottom: number; gap: number };
      const rows: Row[] = [];
      for (const hash of ["#/secrets/vault/personal/mail", "#/secrets/vault/servers/api-keys"]) {
        await open(page, hash);
        await expect(page.locator(".ui-field").first()).toBeVisible();
        rows.push(...await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".ui-field")].filter((row) => row.offsetParent).map((row) => {
          // The label's and the value's line boxes (their cells): what the row lays out. A value in a smaller font than its
          // label sits its glyphs a pixel higher in the same line box, which is the font's doing, not the row's.
          const key = row.querySelector(".ui-kv-key")!.getBoundingClientRect(), value = row.querySelector(".ui-kv-value")!.getBoundingClientRect();
          const frame = row.getBoundingClientRect();
          const under = value.top >= key.bottom - 1;
          return {
            id: row.dataset.id ?? "",
            kind: (row.hasAttribute("data-long") ? "note" : under ? "wrapped" : "one-line") as "one-line" | "wrapped" | "note",
            top: Math.min(key.top, value.top) - frame.top,
            bottom: frame.bottom - Math.max(key.bottom, value.bottom),
            gap: under ? value.top - key.bottom : Number.NaN,
          };
        })));
      }
      const one = rows.find((row) => row.kind === "one-line"), note = rows.find((row) => row.kind === "note");
      expect(one, "a one-line row to compare with").toBeTruthy();
      expect(note, "a note to compare with").toBeTruthy();
      expect(rows.filter((row) => row.kind === "wrapped").length, "some value wraps under its label").toBeGreaterThan(0);
      for (const row of rows.filter((candidate) => candidate.kind !== "one-line")) {
        // Space above the first text and below the last, as in a one-line row, however many lines the row has.
        expect.soft(Math.abs(row.top - one!.top), `${row.id}: space above its label`).toBeLessThanOrEqual(0.5);
        expect.soft(Math.abs(row.bottom - one!.bottom), `${row.id}: space below its value`).toBeLessThanOrEqual(0.5);
        // A value under its label is as far under it as a note's text, one line or several.
        if (row.kind === "wrapped") expect.soft(Math.abs(row.gap - note!.gap), `${row.id}: label to value`).toBeLessThanOrEqual(0.5);
      }
    });
  }
});

// A phone (touch: 44 px fields) and a desktop window. In New login's card every row, the item's Name included, ends its input the
// same distance above the divider under it (#830: Name's input sat on its divider, the field rows' 4 px above theirs).
for (const { width, touch } of [{ width: 393, touch: true }, { width: 1440, touch: false }]) test.describe("New login's rows end alike (#830)", () => {
  test.use({ deviceScaleFactor: 3, hasTouch: touch, isMobile: touch });
  test(`each input sits as far above its row's divider as the others, Name included, at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await open(page, "#/secrets/vault/personal/+new");
    await expect(page.getByLabel("Value of Username")).toBeVisible();
    const rows = await page.evaluate(() => [...document.querySelectorAll(".ui-kv-rows > .ui-item-name, .ui-kv-rows > .ui-field-edit")].map((row) => {
      // The row's value input (not a field's editable name): its bottom against the row's bottom, where the divider is drawn.
      const input = row.querySelector("input.ui-field-input:not(.ui-field-name), textarea.ui-field-input")!;
      return { name: input.getAttribute("aria-label") ?? "", below: row.getBoundingClientRect().bottom - input.getBoundingClientRect().bottom };
    }));
    expect(rows.length, "the Name row and some field rows").toBeGreaterThan(2);
    expect(rows[0]!.name, "the first row is the item's Name").toBe("Name");
    for (const row of rows.slice(1)) expect.soft(Math.abs(row.below - rows[0]!.below), `${row.name} ends ${row.below} above its divider, Name ${rows[0]!.below}`).toBeLessThanOrEqual(0.5);
    // Not on the divider: the space under an input is the row's own, the same 0.25rem as between a label and its input.
    expect(rows[0]!.below, "Name's input stands off its divider").toBeGreaterThanOrEqual(3.5);
  });
});
