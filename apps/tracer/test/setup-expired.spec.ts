// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A setup that cannot finish before its token runs out (#801, D26 amended 2026-12-12), on the production preview build
 * over the test double. The server spends the setup token only when the owner and the roster genesis finish together;
 * until then the new account is pending and reaches nothing else, so the setup card stays up after the recovery key
 * and its button carries the setup line. Here the registration's answer is routed to say the setup is pending with a
 * few seconds left on the token, and the roster signer's save fails, so the card offers "Finish setup" at once. With
 * no press the token runs out: the offer goes, and the card is back at the token step saying "Setup didn't finish. Run
 * the setup command again at the server's console." Desktop and phone screenshots go to the evidence folder.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** The words once the token ran out, as `roster-setup.ts` and the server's sign-in refusal say them. */
const EXPIRED = "Setup didn't finish. Run the setup command again at the server's console.";
/** The owner's line once the quiet attempts gave up (here at once: no seed to sign with). */
const UNFINISHED = "This server isn't fully set up.";
/** Seconds left on the setup token in the routed answer: long enough to see the offer, short enough for a test. */
const TOKEN_LIFE = 4;
/** The two sizes the owner reviews: a desktop window and an iPhone. */
const SIZES = { desktop: { width: 1440, height: 900 }, phone: { width: 393, height: 852 } } as const;

/**
 * The setup line sits by its action (JSETUP review P3-5): right above the card's button, and wholly on screen with it,
 * so a phone shows why the button changed.
 */
async function expectLineAboveButton(page: Page): Promise<void> {
  const line = page.locator("#setup-line");
  const button = page.locator("#setup-next");
  await expect(line).toBeInViewport({ ratio: 1 });
  await expect(button).toBeInViewport({ ratio: 1 });
  const [lineBox, buttonBox] = [await line.boundingBox(), await button.boundingBox()];
  expect(lineBox!.y + lineBox!.height).toBeLessThanOrEqual(buttonBox!.y);
}

/** Walk the setup card to the recovery key with a virtual authenticator, ready to press "Open infraternal". */
async function reachRecovery(page: Page): Promise<void> {
  const reset = await page.context().request.post("/__mock/reset", { maxRetries: 1 });
  const { setup_token: token } = await reset.json() as { setup_token: string };
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  // The server's D26 answer: the account is pending, and the token has TOKEN_LIFE seconds left.
  await page.route("**/auth/registration-finish", async (route) => {
    const answer = await route.fetch();
    const body = { ...await answer.json() as Record<string, unknown>, setup_pending: true, setup_expires_in: TOKEN_LIFE };
    await route.fulfill({ response: answer, json: body });
  });
  await page.route("**/auth/roster-signer-save", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.goto("/?mock=1");
  await expect(page.locator("#setup-card")).toBeVisible();
  await expect(page.locator("#setup-expiry-hint")).toHaveText("The token lasts 30 minutes.");
  await page.locator("#setup-token").fill(token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("ada");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.locator("#recovery-words li")).toHaveCount(24);
  await page.locator(".auth-check").click();
}

for (const size of Object.keys(SIZES) as (keyof typeof SIZES)[]) {
  test(`a setup whose token runs out offers Finish setup only while it lasts, then says the setup didn't finish (${size})`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize(SIZES[size]);
    await page.emulateMedia({ colorScheme: "dark" });
    await reachRecovery(page);
    await page.getByRole("button", { name: "Open infraternal" }).click();

    // No seed to sign with: the card offers Finish setup at once, and the app does not open.
    const finish = page.locator("#setup-next");
    await expect(finish).toHaveText("Finish setup");
    await expect(finish).toBeEnabled();
    await expect(page.locator("#setup-line")).toHaveText(UNFINISHED);
    await expectLineAboveButton(page);
    await expect(page.locator("#setup-back")).toBeHidden();
    await page.screenshot({ path: tracerEvidencePath("setup-expired", `finish-setup-${size}.png`), animations: "disabled" });

    // The token runs out: back to an empty token step, which says what happened and what to do.
    await expect(page.locator("#setup-line")).toHaveText(EXPIRED, { timeout: TOKEN_LIFE * 1000 + 5_000 });
    await expectLineAboveButton(page);
    await expect(page.getByRole("heading", { name: "Make this server yours" })).toBeVisible();
    await expect(page.locator("#setup-token")).toHaveValue("");
    await expect(page.locator("#setup-token")).toBeFocused();
    await expect(page.locator("#welcome-title")).toHaveCount(0);
    await page.screenshot({ path: tracerEvidencePath("setup-expired", `expired-${size}.png`), animations: "disabled" });
  });
}
