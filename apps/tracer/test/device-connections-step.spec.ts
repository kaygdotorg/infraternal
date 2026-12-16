// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's "Set up device connections" step (#1073, #1074, owner ruling 2026-12-15), on the preview build at iPhone
 * size.
 *
 * Right after the first owner signs up, a server whose device connections are not set up yet asks for one passkey
 * touch, then goes on to "Add your server's computer", which sends the person back to the waiting terminal to press
 * Enter. The test double's CA answers the same status and passkey ceremony routes the real server does, and the
 * virtual authenticator supports PRF, so the ceremony runs for real in the page.
 *
 * Screenshots go to the evidence folder (`INFRATERNAL_EVIDENCE_DIR`), under `device-connections-step/`.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectSetupStep } from "./helpers/setup-steps";

/** The card's title, which the terminal names too. */
const TITLE = "Set up device connections";
/** What the passkey touch is for. */
const BODY = "Confirm with your passkey so this server can connect to your devices, starting with the computer it runs on.";
/** The next card's title. */
const OWN_DEVICE = "Add your server's computer";
/** The next card's request: back to the terminal, press Enter, then bring the link. */
const OWN_DEVICE_BODY = "Add the computer your server runs on as a device to open terminals on it. Go back to its terminal and press Enter, then open the link it shows or paste it here.";

test.use({ viewport: { width: 393, height: 852 }, deviceScaleFactor: 3, hasTouch: true });

/** Saves one screenshot of the page in the evidence folder. */
async function shot(page: Page, name: string): Promise<void> {
  await page.screenshot({ path: tracerEvidencePath("device-connections-step", `${name}.png`), animations: "disabled" });
}

/** The CA's state as the page's own status call reads it. */
async function caStatus(page: Page): Promise<{ initialized?: boolean; locked?: boolean }> {
  return await page.evaluate(async () => (await fetch("/remote/ca/status", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).json());
}

/**
 * Runs a first-time setup on a fresh test double whose CA is `ca`, with a virtual PRF passkey, and presses "Open
 * infraternal". The setup line may ask for "Continue" once more for the signer's passkey; it is pressed when offered.
 */
async function signUp(page: Page, ca: { locked: boolean; initialized: boolean }): Promise<void> {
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
  await page.locator("#setup-token").fill(setup.setup_token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("connections_test");
  await page.locator("#setup-display-name").fill("Connections test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  const next = page.locator("#device-connections-later, #own-device-later");
  await expect.poll(async () => {
    if (await next.first().isVisible()) return true;
    const again = page.getByRole("button", { name: "Continue", exact: true });
    if (await again.isVisible() && await again.isEnabled()) await again.click();
    return false;
  }, { timeout: 60_000 }).toBe(true);
}

test("a fresh server asks for one passkey touch, then sends the person back to the terminal", async ({ page }) => {
  await signUp(page, { locked: true, initialized: false });
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await expect(page.getByText(BODY)).toBeVisible();
  // Step 5 of setup's six (#1105).
  await expectSetupStep(page, 5);
  const card = page.locator(".auth-card");
  // Measure the card at rest: its entry animation scales it from 0.99, and a box read near the end of it came out at
  // 43.999 px for the 44 px button (#1102). The button's own height never changed.
  await card.evaluate((element) => Promise.all(element.getAnimations({ subtree: true }).map((animation) => animation.finished)));
  const words = (await card.innerText()).toLowerCase();
  for (const word of ["host", "machine", "certificate", "agent", "\u00b7", "\u2014"]) expect(words).not.toContain(word);
  // The card fits an iPhone screen with nothing to scroll sideways.
  const box = await card.boundingBox();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(393);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  // "Not now" is centred under the primary button, as on the next card, with a full 44 px touch target.
  const confirmBox = (await page.locator("#device-connections-confirm").boundingBox())!;
  const laterBox = (await page.locator("#device-connections-later").boundingBox())!;
  expect(Math.abs((laterBox.x + laterBox.width / 2) - (confirmBox.x + confirmBox.width / 2))).toBeLessThanOrEqual(1);
  expect(laterBox.height).toBeGreaterThanOrEqual(44);
  expect(laterBox.y).toBeGreaterThanOrEqual(confirmBox.y + confirmBox.height + 8 - 0.5);
  await shot(page, "01-set-up-device-connections-iphone");

  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("heading", { name: OWN_DEVICE })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(OWN_DEVICE_BODY)).toBeVisible();
  await expectSetupStep(page, 6);
  expect(await caStatus(page)).toMatchObject({ initialized: true, locked: false });
  await shot(page, "02-back-to-terminal-iphone");
});

test("a passkey that fails stays on the card with its reason, and trying again goes on", async ({ page }) => {
  await signUp(page, { locked: true, initialized: false });
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await page.route("**/remote/ca/bootstrap/start", (route) => route.fulfill({ status: 403, json: {} }), { times: 1 });
  const confirm = page.getByRole("button", { name: "Confirm with passkey" });
  await confirm.click();
  await expect(page.getByRole("alert")).toHaveText("Couldn't set up device connections. Use an administrator passkey and try again.");
  await expect(confirm).toBeEnabled();
  // The error box keeps one 16 px step of the scale above the button, as the auth cards space their blocks.
  const errorBox = await page.locator("#device-connections-error").boundingBox();
  const confirmBox = await confirm.boundingBox();
  expect(Math.abs(confirmBox!.y - (errorBox!.y + errorBox!.height) - 16)).toBeLessThanOrEqual(0.5);
  await shot(page, "03-passkey-failed-iphone");
  await confirm.click();
  await expect(page.getByRole("heading", { name: OWN_DEVICE })).toBeVisible({ timeout: 30_000 });
});

test("a server that does not answer in time shows checking, then Try again, which asks again and goes on", async ({ page }) => {
  // The first status question never gets an answer; the page must not wait on it for ever.
  let held = 0;
  await page.route("**/remote/ca/status", () => { held += 1; }, { times: 1 });
  await signUp(page, { locked: true, initialized: false });
  const button = page.locator("#device-connections-confirm");
  await expect(button).toHaveText("Checking device connections");
  await expect(button).toBeDisabled();
  await expect(page.getByRole("button", { name: "Not now" })).toBeEnabled();
  await shot(page, "04-checking-iphone");
  await expect(page.getByRole("alert")).toHaveText("Couldn't check device connections. Check your connection and try again.", { timeout: 15_000 });
  await expect(button).toHaveText("Try again");
  expect(held).toBe(1);
  // The view drawn again keeps its place in the count.
  await expectSetupStep(page, 5);
  await shot(page, "05-no-answer-iphone");
  await button.click();
  await expect(page.getByRole("button", { name: "Confirm with passkey" })).toBeEnabled({ timeout: 15_000 });
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await expect(page.getByRole("alert")).toBeHidden();
});

test("a passkey with no copy of the account key says it cannot set up device connections on a fresh server", async ({ page }) => {
  await signUp(page, { locked: true, initialized: false });
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  // The server holds no copy of the account key for this passkey, so the ceremony stops before any secret is derived.
  await page.route("**/auth/wraps", (route) => route.fulfill({ json: [] }), { times: 1 });
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("This passkey cannot set up device connections. Sign in with an administrator passkey and try again.");
});

test("a restarted server, whose device connections exist but are locked, says unlock in its title and its refusal", async ({ page }) => {
  await signUp(page, { locked: true, initialized: true });
  await expect(page.getByRole("heading", { name: "Unlock device connections" })).toBeVisible();
  await page.route("**/remote/ca/bootstrap/start", (route) => route.fulfill({ status: 403, json: {} }), { times: 1 });
  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("alert")).toHaveText("Couldn't unlock device connections. Use an administrator passkey and try again.");
});

test("Not now ends setup with the welcome and leaves device connections for later", async ({ page }) => {
  await signUp(page, { locked: true, initialized: false });
  await page.getByRole("button", { name: "Not now" }).click();
  await expect(page.getByRole("heading", { name: "Welcome to infraternal" })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Terminal input" }).first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("heading", { name: OWN_DEVICE })).toHaveCount(0);
  expect(await caStatus(page)).toMatchObject({ initialized: false, locked: true });
});

test("a server whose device connections are already unlocked goes straight to the server's computer", async ({ page }) => {
  await signUp(page, { locked: false, initialized: true });
  await expect(page.getByRole("heading", { name: OWN_DEVICE })).toBeVisible();
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
});
