// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Steps shared by the real-server Add host specs: making the first-run owner with a virtual passkey that supports PRF,
 * and setting up or unlocking device connections from the palette.
 */
import { expect, type BrowserContext, type CDPSession, type Page } from "playwright/test";
import { personName, type RealServer } from "./server";
import { openInfraternalAfterSetup } from "../test/helpers/owner-setup";

/** The page's virtual authenticator: the DevTools session that made it and its id, to read the passkeys it holds. */
export interface VirtualAuthenticator { cdp: CDPSession; authenticatorId: string }

/**
 * Signs up the first-run owner `name` on `server` in `page` (virtual PRF authenticator) and waits for the shell (#691).
 * Returns the authenticator, so a spec can count the passkeys made later.
 */
export async function enrolOwner(context: BrowserContext, page: Page, server: RealServer, name: string): Promise<VirtualAuthenticator> {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await page.goto(server.origin);
  await page.locator("#setup-token").evaluate((element, token) => {
    (element as HTMLInputElement).value = token;
    element.dispatchEvent(new Event("input", { bubbles: true }));
  }, server.token);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.locator("#setup-username").fill(personName(name));
  await page.locator("#setup-display-name").fill(name);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await page.locator(".auth-check").click();
  await openInfraternalAfterSetup(page);
  return { cdp, authenticatorId };
}

/**
 * Sets up or unlocks device connections from the palette row: a brand-new account has no device yet, so it gets no
 * restart toast (#512), but the first device needs them all the same. The row says "Set up" before the server's first
 * confirmation and "Unlock" after a restart. It appears once the page has learned the lock state (about a second after
 * first paint), so the palette is opened again until it is there.
 */
export async function unlockViaPalette(page: Page): Promise<void> {
    await expect.poll(async () => {
      await page.keyboard.press("Control+Shift+K");
      await expect(page.locator("#palette")).toBeVisible();
      await page.keyboard.type("device connections");
      const labels = (await page.locator("#palette-results .result-label").allTextContents()).map((label) => label.trim());
      const found = labels.includes("Set up device connections") || labels.includes("Unlock device connections");
      if (!found) { await page.keyboard.press("Escape"); await expect(page.locator("#palette")).toBeHidden(); }
      return found;
    }, { timeout: 30_000 }).toBe(true);
    await page.keyboard.press("Enter");
    await expect(page.locator(".ui-toast").filter({ hasText: "Device connections unlocked" })).toBeVisible({ timeout: 30_000 });
}
