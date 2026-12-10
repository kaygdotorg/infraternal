// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where a vault is kept (#830 S3, the D452 mockup): New vault's "Store on" choice and a host page's "Store vaults on this host"
 * switch. It runs against the preview build with `?storage=`, whose in-memory stand-in says which hosts store vaults:
 * `none`, `one` (build-01, keeping 3 vaults) or `two` (build-01 and nix-cache, which keeps none).
 *
 * The rules it holds: the choice offers only hosts that store vaults; one such host comes chosen; with two nothing is chosen and
 * Create waits for the owner's pick, so the app never picks between them; with none the form says so and offers the hosts' pages.
 * On the host page, turning storage off while vaults are kept there asks first and Keep on leaves it on, and an offline host's
 * switch cannot change. The pure rule is unit-tested in `store-on-choice.test.ts`.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell at `hash` with the mesh served and the storage scene `scene`, optionally with `offline` already dropped. */
async function open(page: Page, scene: "none" | "one" | "two", hash: string, offline = ""): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [] } });
  if (offline) await page.request.post("/__mock/mesh/node", { data: { name: offline, state: "offline" } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink&storage=${scene}${hash}`);
  await expect(page.locator(".sh-content").first()).toBeVisible({ timeout: 20_000 });
}

/** Opens New vault from the Secrets page and waits for its form. */
async function newVault(page: Page): Promise<void> {
  await page.getByRole("button", { name: "New vault" }).first().click();
  await expect(page.getByText("Store on", { exact: true }).first()).toBeVisible();
}

/** The "Store on" rows, as hosts by name. */
const storeOnRows = (page: Page) => page.locator(".ui-grouped-section").filter({ has: page.getByText("Store on", { exact: true }) }).locator(".ui-grouped-row");
/** The form's Create button, the one that must wait for a name and a chosen host. */
const create = (page: Page) => page.locator(".sh-new-vault-actions").getByRole("button", { name: "Create" });
/** The chosen "Store on" row: the list's one selected row. */
const selected = (page: Page) => storeOnRows(page).and(page.locator("[data-selected=\"true\"]"));

test("with two hosts storing vaults nothing is chosen and Create waits for the owner's pick", async ({ page }) => {
  await open(page, "two", "#/secrets");
  await newVault(page);
  await expect(storeOnRows(page)).toHaveCount(2);
  await expect(storeOnRows(page).filter({ hasText: "build-01" })).toHaveCount(1);
  await expect(storeOnRows(page).filter({ hasText: "nix-cache" })).toHaveCount(1);
  // Hosts that do not store vaults are not offered.
  await expect(storeOnRows(page).filter({ hasText: "edge-arm" })).toHaveCount(0);
  await page.getByLabel("Vault name").fill("Family");
  await expect(selected(page)).toHaveCount(0);
  await expect(create(page)).toBeDisabled();
  await storeOnRows(page).filter({ hasText: "nix-cache" }).click();
  await expect(selected(page)).toHaveCount(1);
  await expect(selected(page)).toContainText("nix-cache");
  await expect(create(page)).toBeEnabled();
});

test("with one host storing vaults it comes chosen, and Create needs only a name", async ({ page }) => {
  await open(page, "one", "#/secrets");
  await newVault(page);
  await expect(storeOnRows(page)).toHaveCount(1);
  await expect(selected(page)).toContainText("build-01");
  await expect(create(page)).toBeDisabled();
  await page.getByLabel("Vault name").fill("Family");
  await expect(create(page)).toBeEnabled();
});

test("while New vault is open the chosen host is the page's only selected row, and Cancel gives the vault list its row back", async ({ page }) => {
  // A list fills a row only while that row's page is open beside it (D455), so a vault is open to start with.
  await open(page, "one", "#/secrets/vault/personal");
  const window = page.locator(".sh-content").first();
  await expect(window.locator(".ui-grouped-row[data-selected=\"true\"]")).toHaveCount(1);
  await newVault(page);
  await expect(selected(page)).toContainText("build-01");
  await expect(window.locator(".ui-grouped-row[data-selected=\"true\"]")).toHaveCount(1);
  await page.locator(".sh-new-vault-actions").getByRole("button", { name: "Cancel" }).click();
  await expect(window.locator(".ui-grouped-row[data-selected=\"true\"]")).toHaveCount(1);
  await expect(window.locator(".ui-grouped-row[data-selected=\"true\"]")).toContainText("Personal");
});

test("with no host storing vaults the form says so, offers the hosts' pages and no Create", async ({ page }) => {
  await open(page, "none", "#/secrets");
  await newVault(page);
  await expect(page.getByText("No host stores vaults yet.")).toBeVisible();
  await expect(page.getByText("Turn it on for a host", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Vault name")).toHaveCount(0);
  await expect(create(page)).toBeHidden();
  // A host's row opens its page, where the storage switch is.
  await page.locator(".sh-content .ui-grouped-row").filter({ hasText: "nix-cache" }).first().click();
  await expect(page.locator(".ui-setting[data-setting=\"host-role-vaults\"]")).toBeVisible();
});

test("a host keeping vaults asks before storage turns off, and Keep on leaves it on", async ({ page }) => {
  await open(page, "one", "#/mesh/nodes/1");
  const row = page.locator(".ui-setting[data-setting=\"host-role-vaults\"]");
  await expect(row).toContainText("Keeps 3 of your vaults.");
  const box = row.locator("input[type=checkbox]");
  await expect(box).toBeChecked();
  await row.locator(".ui-switch").click();
  await expect(page.getByText("Stop storing vaults on build-01?")).toBeVisible();
  await expect(page.getByText("Your 3 vaults stay on build-01, but no device can open or change them until you turn this back on.")).toBeVisible();
  await page.getByRole("button", { name: "Keep on" }).click();
  await expect(box).toBeChecked();
  // The question leaves with its closing motion before it is asked again.
  await expect(page.locator("[id^=ui-confirm-tip]")).toHaveCount(0);
  await row.locator(".ui-switch").click();
  await page.getByRole("button", { name: "Turn off" }).click();
  await expect(box).not.toBeChecked();
  await expect(row).toContainText("3 of your vaults are still here, closed until you turn this on.");
});

for (const view of [{ width: 1440, height: 900 }, { width: 393, height: 852 }, { width: 320, height: 640 }]) {
  test(`at ${view.width} px the turn-off question leaves its row readable and keeps the host's name whole`, async ({ page }) => {
    await open(page, "one", "#/mesh/nodes/1");
    await page.setViewportSize(view);
    const row = page.locator(".ui-setting[data-setting=\"host-role-vaults\"]");
    await row.scrollIntoViewIfNeeded();
    await row.locator(".ui-switch").click();
    const card = page.locator(".ui-confirm-tip");
    await expect(card).toBeVisible();
    // The host is its entity chip, one unit on one line, in the question and in the effect.
    const chips = card.locator(".ui-entity");
    await expect(chips).toHaveCount(2);
    for (const chip of await chips.all()) {
      await expect(chip).toHaveText("build-01");
      const lines = await chip.evaluate((el) => el.getClientRects().length);
      expect(lines).toBe(1);
    }
    // The card opens above or below the row, never over its title or description (polled: it grows in from its tail).
    await expect.poll(async () => {
      const a = (await row.boundingBox())!, b = (await card.boundingBox())!;
      return b.y + b.height <= a.y + 0.5 || b.y >= a.y + a.height - 0.5;
    }).toBe(true);
  });
}

test("an offline host's storage switch cannot change and says why", async ({ page }) => {
  await open(page, "one", "#/mesh/nodes/1", "build-01");
  const row = page.locator(".ui-setting[data-setting=\"host-role-vaults\"]");
  await expect(row).toContainText("This host is offline, so the switch can't change now.");
  await expect(row.locator("input[type=checkbox]")).toBeDisabled();
});

test("on a phone the vaults list's + is New vault, and it opens the same form", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 393, height: 852 } });
  const page = await context.newPage();
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [] } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink&storage=one#/secrets");
  await page.locator(".sh-accessory").getByRole("button", { name: "New vault" }).tap();
  await expect(selected(page)).toContainText("build-01");
  await context.close();
});

// A phone (touch: the 44 px field height) and a desktop window. The vault's name is a field on its own in a card: it is as tall
// as a field in New login's card, and it sits the same distance in from every edge of its card, the grouped-list row inset that
// puts New login's fields in from their card's left (#830: it sat 9 px in from the top and bottom but 17 px from the sides).
for (const { width, touch } of [{ width: 393, touch: true }, { width: 1440, touch: false }]) test.describe("New vault's name field (#830)", () => {
  test.use({ deviceScaleFactor: 3, hasTouch: touch, isMobile: touch });
  test(`sits one row inset in from every edge of its card and is a field's height, at ${width} px`, async ({ page }) => {
    // The input's border box against its card's padding box (inside the card's 1 px border).
    const insets = (input: string) => page.locator(input).first().evaluate((element) => {
      const card = element.closest(".ui-row-card")!, box = element.getBoundingClientRect(), frame = card.getBoundingClientRect();
      const edge = getComputedStyle(card), left = parseFloat(edge.borderLeftWidth), top = parseFloat(edge.borderTopWidth);
      return { height: box.height, left: box.left - frame.left - left, right: frame.right - parseFloat(edge.borderRightWidth) - box.right, top: box.top - frame.top - top, bottom: frame.bottom - parseFloat(edge.borderBottomWidth) - box.bottom };
    });
    await open(page, "one", "#/secrets/vault/personal/+new");
    await page.setViewportSize({ width, height: 900 });
    const login = await insets("input[aria-label='Value of Username']");
    await open(page, "one", "#/secrets");
    await page.setViewportSize({ width, height: 900 });
    // The list is drawn before New vault is pressed, so the press reaches a mounted page. A phone's New vault is the window
    // bar's + (the accessory); a desktop's is the list window's action.
    await expect(page.getByText("Personal", { exact: true }).first()).toBeVisible();
    if (touch) await page.locator(".sh-accessory").getByRole("button", { name: "New vault" }).tap();
    else await page.getByRole("button", { name: "New vault", exact: true }).first().click();
    await expect(page.getByLabel("Vault name")).toBeVisible();
    const name = await insets("input[aria-label='Vault name']");
    expect.soft(Math.abs(name.height - login.height), `name field ${name.height} tall, a New login field ${login.height}`).toBeLessThanOrEqual(0.5);
    for (const side of ["left", "right", "top", "bottom"] as const) {
      expect.soft(Math.abs(name[side] - login.left), `name field's ${side} inset ${name[side]}, the row inset ${login.left}`).toBeLessThanOrEqual(0.5);
    }
  });
});
