// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The API keys group of Settings, Access, on a real server (#822). The production server binary answers
 * `POST /auth/api-list`, a production tracer build draws the reply, and one account is enrolled in a fresh browser with
 * the QA software authenticator (a virtual passkey). A new account has no keys, so the group must say so; before the fix
 * it showed "Couldn’t read your API keys." because the shell expected a bare list and the server sends
 * `{keys, next_cursor}`. Each size keeps a screenshot outside the checkout, in `JKEYS_EVIDENCE` when it is set.
 *
 *   INFRATERNAL_BIN=... bun x playwright test -c playwright.real.config.ts real/access-keys.spec.ts
 */
import { mkdir, readFile } from "node:fs/promises";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { personName, startRealServer } from "./server";

/** Where the screenshots go. */
const captures = process.env.JKEYS_EVIDENCE ?? tracerEvidencePath("access-keys");

/** The two sizes: a desktop window and an iPhone. */
const forms = [
  { name: "desktop", viewport: { width: 1440, height: 900 }, touch: false },
  { name: "iphone", viewport: { width: 393, height: 852 }, touch: true },
] as const;

for (const form of forms) {
  test(`a new account sees an empty key list in Settings, Access at ${form.name} size`, async ({ browser }) => {
    test.setTimeout(180_000);
    await mkdir(captures, { recursive: true });
    // A fresh server per size: its setup token works once.
    const server = await startRealServer();
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, viewport: form.viewport, deviceScaleFactor: 2, hasTouch: form.touch,
      ...(form.touch ? { isMobile: true } : {}),
    });
    try {
      const software = (await readFile("../../scripts/real-device-qa-sw-authenticator.js", "utf8")).replace("__SW_ORIGIN__", server.origin);
      await context.addInitScript({ content: `
        let credential;
        window.__swSave = async (value) => { credential = value; };
        window.__swLoad = async () => credential;
        ${software}
      ` });
      const page = await context.newPage();
      await page.goto(server.origin + "/?theme=ink&bg=none");
      await page.locator("#setup-token").fill(server.token);
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await page.locator("#setup-username").fill(personName("keys_owner"));
      await page.locator("#setup-display-name").fill("Keys owner");
      await page.getByRole("button", { name: "Continue", exact: true }).click();
      await page.getByRole("button", { name: "Create passkey" }).click();
      await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
      await page.locator(".auth-check").click();
      await page.getByRole("button", { name: "Open infraternal" }).click();
      await page.locator(".sh-root").waitFor({ timeout: 60_000 });

      const listed = page.waitForResponse((response) => new URL(response.url()).pathname === "/auth/api-list");
      await page.evaluate(() => { location.hash = "#/settings/access"; });
      const reply = await listed;
      expect(reply.status()).toBe(200);
      // The server's own answer for an account with no keys, as the contract documents it.
      expect(await reply.json()).toEqual({ keys: [], next_cursor: null });

      const group = page.locator(".sh-access-keys-group");
      await expect(group).toContainText("No API keys", { timeout: 15_000 });
      await expect(page.getByText("Couldn’t read your API keys.")).toHaveCount(0);
      await expect(group.getByRole("button", { name: "Try again" })).toHaveCount(0);
      await page.screenshot({ path: `${captures}/settings-access-${form.name}.png` });
    } finally {
      await context.close();
      await server.dispose();
    }
  });
}
