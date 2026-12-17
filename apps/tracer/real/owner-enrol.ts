// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The first-run owner step shared by the real-server specs: making the owner with a virtual passkey that supports PRF.
 */
import { type BrowserContext, type CDPSession, type Page } from "playwright/test";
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
