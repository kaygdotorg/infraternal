// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's step row over all six setup cards (#1105, owner ruling 2026-12-16), on the preview build at iPhone and
 * desktop size.
 *
 * Before #1105 the sign-up wizard counted "step 4 of 4" at the recovery key, and then "Set up device connections"
 * and "Add your server's computer" followed with no count, so setup looked finished when it wasn't. Now every card
 * shows the same row of six steps and its own "step N of 6" line:
 *
 * 1. the setup token, 2. the name, 3. the passkey, 4. the recovery key, 5. "Set up device connections",
 * 6. "Add your server's computer".
 *
 * On a phone the row fits the card with nothing to scroll sideways, and a finished step that goes back is a 44 px
 * touch target. "Not now" on step 5 ends setup with the welcome, as before.
 *
 * Screenshots go to the evidence folder (`INFRATERNAL_EVIDENCE_DIR`), under `setup-steps/`.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectSetupStep } from "./helpers/setup-steps";

/** The sizes the row is checked at: the smallest phone width (320 px), an iPhone (touch) and a desktop window. */
const SIZES = [
  { name: "iphone-320", viewport: { width: 320, height: 568 }, deviceScaleFactor: 2, hasTouch: true },
  { name: "iphone", viewport: { width: 393, height: 852 }, deviceScaleFactor: 3, hasTouch: true },
  { name: "desktop", viewport: { width: 1280, height: 800 }, deviceScaleFactor: 1, hasTouch: false },
] as const;

/** The smallest touch target, in CSS pixels. */
const TOUCH = 44;

/** Saves one screenshot of the page in the evidence folder. */
async function shot(page: Page, size: string | undefined, name: string): Promise<void> {
  if (size === undefined) return;
  await page.screenshot({ path: tracerEvidencePath("setup-steps", `${name}-${size}.png`), animations: "disabled" });
}

/**
 * Expects the row to fit inside the card, the card to fit the screen with nothing to scroll sideways, and every dot
 * that can be pressed (a finished step in the wizard) to take a press of at least {@link TOUCH} px each way.
 */
async function expectRowFits(page: Page): Promise<void> {
  const card = (await page.locator(".auth-card").boundingBox())!;
  const row = (await page.locator(".auth-card ol.auth-steps").boundingBox())!;
  expect(row.x).toBeGreaterThanOrEqual(card.x);
  expect(row.x + row.width).toBeLessThanOrEqual(card.x + card.width + 0.5);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  // The press area is the dot's ::before square, read from its own used size, centred on the dot.
  const targets = await page.locator(".auth-card ol.auth-steps .auth-dot:not(:disabled)").evaluateAll((dots) => dots.map((dot) => {
    const area = getComputedStyle(dot, "::before");
    const box = dot.getBoundingClientRect();
    return { width: parseFloat(area.width), height: parseFloat(area.height), centre: box.left + box.width / 2 };
  }));
  for (const target of targets) {
    expect(target.width).toBeGreaterThanOrEqual(TOUCH);
    expect(target.height).toBeGreaterThanOrEqual(TOUCH);
  }
  // Neighbouring press squares never overlap: their centres sit at least one square apart.
  for (let i = 1; i < targets.length; i += 1) {
    expect(targets[i]!.centre - targets[i - 1]!.centre).toBeGreaterThanOrEqual((targets[i]!.width + targets[i - 1]!.width) / 2);
  }
  // The bars between dots stay visible lines, not specks.
  const bars = await page.locator(".auth-card ol.auth-steps .auth-step-bar").evaluateAll((list) => list.map((bar) => bar.getBoundingClientRect().width));
  for (const width of bars) expect(width).toBeGreaterThanOrEqual(8);
}

/**
 * Starts a first-time setup on a fresh test double whose device connections are `ca` (by default still to be set up),
 * with a virtual passkey that supports PRF, and returns the setup token.
 */
async function freshSetup(page: Page, ca = { locked: true, initialized: false }): Promise<string> {
  const context = page.context();
  await context.request.post("/__mock/reset");
  await context.request.post("/__mock/ca", { data: ca });
  const setup = await (await context.request.get("/__mock/setup-token")).json() as { setup_token: string };
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  await page.goto("/?mock=1");
  return setup.setup_token;
}

/**
 * From the recovery key with its box ticked, presses "Open infraternal" and waits for "Set up device connections".
 * The setup line may ask for "Continue" once more for the signer's passkey; it is pressed when offered.
 */
async function openToDeviceConnections(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Open infraternal" }).click();
  const next = page.locator("#device-connections-later");
  await expect.poll(async () => {
    if (await next.isVisible()) return true;
    const again = page.getByRole("button", { name: "Continue", exact: true });
    if (await again.isVisible() && await again.isEnabled()) await again.click();
    return false;
  }, { timeout: 60_000 }).toBe(true);
}

/**
 * Drives setup from the token to "Set up device connections", checking the row on each of the wizard's four cards and
 * saving a screenshot of each when `size` names the screen.
 */
async function walkTheWizard(page: Page, size?: string): Promise<void> {
  const token = await freshSetup(page);
  await expect(page.getByRole("heading", { name: "Make this server yours" })).toBeVisible();
  await expectSetupStep(page, 1);
  await expectRowFits(page);
  await shot(page, size, "1-token");
  await page.locator("#setup-token").fill(token);
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByRole("heading", { name: "Who are you?" })).toBeVisible();
  await expectSetupStep(page, 2);
  await expectRowFits(page);
  await page.locator("#setup-username").fill("steps_test");
  await page.locator("#setup-display-name").fill("Steps test");
  await shot(page, size, "2-name");
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByRole("heading", { name: "Create your passkey" })).toBeVisible();
  await expectSetupStep(page, 3);
  await expectRowFits(page);
  await shot(page, size, "3-passkey");
  await page.getByRole("button", { name: "Create passkey" }).click();

  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await expectSetupStep(page, 4);
  await expectRowFits(page);
  await shot(page, size, "4-recovery-key");
  await page.locator(".auth-check").click();
  await openToDeviceConnections(page);
}

for (const size of SIZES) {
  test.describe(size.name, () => {
    test.use({ viewport: size.viewport, deviceScaleFactor: size.deviceScaleFactor, hasTouch: size.hasTouch });

    test("every setup card counts six steps, through to the server's computer", async ({ page }) => {
      await walkTheWizard(page, size.name);

      await expect(page.getByRole("heading", { name: "Set up device connections" })).toBeVisible();
      await expectSetupStep(page, 5);
      await expectRowFits(page);
      // The account exists now: no finished dot goes back.
      await expect(page.locator(".auth-card ol.auth-steps .auth-dot:not(:disabled)")).toHaveCount(0);
      await shot(page, size.name, "5-device-connections");
      await page.getByRole("button", { name: "Confirm with passkey" }).click();

      await expect(page.getByRole("heading", { name: "Add your server's computer" })).toBeVisible({ timeout: 30_000 });
      await expectSetupStep(page, 6);
      await expectRowFits(page);
      await expect(page.locator(".auth-card ol.auth-steps .auth-dot:not(:disabled)")).toHaveCount(0);
      await shot(page, size.name, "6-server-computer");
      await page.getByRole("button", { name: "Not now" }).click();
      await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
    });
  });
}

test.describe("iphone back", () => {
  test.use({ viewport: SIZES[0].viewport, deviceScaleFactor: SIZES[0].deviceScaleFactor, hasTouch: true });

  test("a finished wizard step goes back from its dot, and the count follows", async ({ page }) => {
    const token = await freshSetup(page);
    await page.locator("#setup-token").fill(token);
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByRole("heading", { name: "Who are you?" })).toBeVisible();
    await expectRowFits(page);
    await page.getByRole("button", { name: "Step 1, done" }).tap();
    await expect(page.getByRole("heading", { name: "Make this server yours" })).toBeVisible();
    await expectSetupStep(page, 1);
  });

  test("going back to the passkey step by its dot from the keyboard keeps focus in the card", async ({ page }) => {
    const token = await freshSetup(page);
    await page.locator("#setup-token").fill(token);
    await page.getByRole("button", { name: "Continue" }).click();
    await page.locator("#setup-username").fill("steps_test");
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "Create passkey" }).click();
    await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
    await page.getByRole("button", { name: "Step 3, done" }).focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Create your passkey" })).toBeVisible();
    await expectSetupStep(page, 3);
    // The pressed dot was redrawn; focus lands on the step's button, not the page.
    await expect(page.locator("#setup-next")).toBeFocused();
  });

  test("a server with nothing to set up skips device connections and counts step 5 done", async ({ page }) => {
    const token = await freshSetup(page, { locked: false, initialized: true });
    await page.locator("#setup-token").fill(token);
    await page.getByRole("button", { name: "Continue" }).click();
    await page.locator("#setup-username").fill("steps_skip");
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "Create passkey" }).click();
    await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
    await page.locator(".auth-check").click();
    await page.getByRole("button", { name: "Open infraternal" }).click();
    const later = page.locator("#own-device-later");
    await expect.poll(async () => {
      if (await later.isVisible()) return true;
      const again = page.getByRole("button", { name: "Continue", exact: true });
      if (await again.isVisible() && await again.isEnabled()) await again.click();
      return false;
    }, { timeout: 60_000 }).toBe(true);
    await expect(page.getByRole("heading", { name: "Set up device connections" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Add your server's computer" })).toBeVisible();
    await expectSetupStep(page, 6);
  });

  test("Not now on device connections ends setup with the welcome", async ({ page }) => {
    await walkTheWizard(page);
    await expectSetupStep(page, 5);
    await page.getByRole("button", { name: "Not now" }).click();
    await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
    await expect(page.locator("ol.auth-steps")).toHaveCount(0);
  });
});
