// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A setup the server keeps pending until its genesis (#801, D26 amended 2026-12-12; JSETUP review P3-6), end to end on
 * the production preview build over the test double in its pending-setup mode (`/__mock/reset` with
 * `{ "setupPending": true }`). Nothing is routed by the spec: every answer is the double's.
 *
 * The registration answers that the setup is pending. What happens next depends on the roster signer WebAssembly:
 *
 * - A checkout with only the placeholder (`packages/browser-signer/vendor`, filled by
 *   `scripts/build-browser-signer-wasm`) makes no seed. The setup must then stay pending: the card stays up with the
 *   setup line above "Finish setup", the page never starts the genesis, and the app does not open.
 * - With the signer built, the page saves the account's signer wrap, carrying the seed's public key (JSIGNER r6
 *   review P3-E), and starts the genesis, which the double answers as done; only then does the app open. This test
 *   is skipped in a placeholder checkout, since its seed cannot exist there.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";

/** Whether this checkout vendors only the signer placeholder: its loader names the build script that replaces it. */
const SIGNER_PLACEHOLDER = readFileSync(
  resolve(import.meta.dirname, "../../../packages/browser-signer/vendor/infraternal_browser_signer.js"), "utf8",
).includes("not built in this checkout");

/** What the double answered to the two setup requests the spec watches, in order. */
type Answer = { action: string; body: Record<string, unknown> };

/** What `/__mock/setup-state` reports: whether the genesis start finished the setup, and the saved signer wraps. */
type SetupState = { finished: boolean; signers: { key_id: string; signer_public: string }[] };

/**
 * Reset the double into its pending-setup mode, add a PRF-capable virtual authenticator, and walk the setup up to
 * "Open infraternal": token, name, passkey, recovery words. Returns the watched answers, filled as they arrive.
 */
async function walkPendingSetup(page: Page): Promise<Answer[]> {
  const reset = await page.context().request.post("/__mock/reset", { data: { setupPending: true }, maxRetries: 1 });
  const { setup_token: token } = await reset.json() as { setup_token: string };
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  const answers: Answer[] = [];
  page.on("response", async (response) => {
    const action = new URL(response.url()).pathname.replace("/auth/", "");
    if (action === "registration-finish" || action === "roster-genesis-start") {
      answers.push({ action, body: await response.json().catch(() => ({})) as Record<string, unknown> });
    }
  });
  await page.goto("/?mock=1");
  await page.locator("#setup-token").fill(token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("ada");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.locator("#recovery-words li")).toHaveCount(24);
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  return answers;
}

/** The double's view of the setup. */
async function setupState(page: Page): Promise<SetupState> {
  return await (await page.context().request.get("/__mock/setup-state")).json() as SetupState;
}

test("a pending setup with no signer seed stays pending: the card stays up and the genesis never starts", async ({ page }) => {
  test.skip(!SIGNER_PLACEHOLDER, "the signer is built here: the setup finishes (next test)");
  test.setTimeout(60_000);
  const answers = await walkPendingSetup(page);

  const finish = page.getByRole("button", { name: "Finish setup" });
  await expect(finish).toBeVisible({ timeout: 30_000 });
  await expect(page.locator("#setup-line")).toHaveText("This server isn't fully set up.");
  // The line sits by its action, above the button, and both are wholly on screen.
  await expect(page.locator("#setup-line")).toBeInViewport({ ratio: 1 });
  await expect(finish).toBeInViewport({ ratio: 1 });
  const line = await page.locator("#setup-line").boundingBox();
  const button = await finish.boundingBox();
  expect(line!.y + line!.height).toBeLessThanOrEqual(button!.y);
  await expect(page.locator("#welcome-title")).toHaveCount(0);
  expect(answers.map(({ action }) => action)).toEqual(["registration-finish"]);
  expect(answers[0]!.body).toMatchObject({ ok: true, setup_pending: true, setup_expires_in: 1800 });
  expect(await setupState(page)).toEqual({ finished: false, signers: [] });
});

test("a pending setup opens the app only after the page saved its signer and the setup finished", async ({ page }) => {
  test.skip(SIGNER_PLACEHOLDER, "needs the roster signer WebAssembly (scripts/build-browser-signer-wasm)");
  test.setTimeout(60_000);
  const answers = await walkPendingSetup(page);

  // Setup's last step (#901 G4) comes first, once the setup finished; "Not now" goes on to the welcome.
  await expect(page.locator("#own-device-later")).toBeVisible({ timeout: 30_000 });
  await page.locator("#own-device-later").click();
  await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
  expect(answers.map(({ action }) => action)).toEqual(["registration-finish", "roster-genesis-start"]);
  expect(answers[0]!.body).toMatchObject({ ok: true, setup_pending: true, setup_expires_in: 1800 });
  expect(answers[1]!.body).toEqual({ state: "exists" });
  const state = await setupState(page);
  expect(state.finished).toBe(true);
  expect(state.signers).toHaveLength(1);
  // The composite public key, base64url: 1,984 bytes.
  expect(Buffer.from(state.signers[0]!.signer_public, "base64url")).toHaveLength(1984);
});
