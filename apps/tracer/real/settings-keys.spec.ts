/**
 * Settings → You → Apps against the real server (J1814, D343, D370): a key made through the real device-approval flow is listed
 * under "Sign-in keys", and Revoke removes it on the server. No test double: the server's own `/auth/api-list` and
 * `/auth/api-revoke` answer, so the page and the server cannot drift apart unnoticed.
 */
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { paletteOpen } from "../test/settings-palette";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";

/** The desktop and phone viewports the real-server walk runs at. */
const sizes = [{ name: "desktop", width: 1440, height: 900 }, { name: "phone", width: 393, height: 852 }] as const;

for (const size of sizes) {
  test(`a real key is listed, then revoked, from Settings at ${size.name}`, async ({ browser }) => {
    test.setTimeout(240_000);
    const out = tracerEvidencePath("settings-keys-real");
    mkdirSync(out, { recursive: true });
    const server = await startRealServer({});
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: size.width, height: size.height }, ...(size.name === "phone" ? { hasTouch: true, isMobile: true, deviceScaleFactor: 3 } : {}) });
    const page = await context.newPage();
    try {
      await enrolOwner(context, page, server, `keys_${size.name}`);
      const post = (action: string, body: unknown) => page.evaluate(async ([a, b]) => {
        const r = await fetch(`/auth/${a as string}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) });
        return { status: r.status, json: await r.json().catch(() => undefined) as Record<string, unknown> | undefined };
      }, [action, body] as const);

      // A command-line sign-in asks for a key; the person approves it with the passkey on the real approval page.
      const started = await post("device-start", { device: "j1814-laptop", scopes: ["hosts:read", "status:read"] });
      expect(started.status).toBe(200);
      const code = started.json!.user_code as string;
      const poll = started.json!.poll_token as string;
      const approval = await context.newPage();
      await approval.goto(`${server.origin}/?device_code=${code}`);
      await expect(approval.getByText("j1814-laptop", { exact: true })).toBeVisible({ timeout: 30_000 });
      await approval.locator("#device-approval-code-match").check();
      await approval.getByRole("button", { name: "Approve with passkey" }).click();
      await expect.poll(async () => (await post("device-redeem", { token: poll })).status, { timeout: 30_000 }).toBe(200);
      await approval.close();

      await paletteOpen(page, "Apps", "you.apps");
      const live = page.locator(".ui-window[data-window-id='s-you-apps'] .cl-keys-live");
      await expect(live.locator("h3.ui-ts-title")).toHaveText(["Sign-in keys"], { timeout: 20_000 });
      const row = live.locator(".ui-sp-device", { hasText: "j1814-laptop" });
      await expect(row).toHaveCount(1);
      await expect(row).toContainText("Access: see hosts, see status");
      await page.screenshot({ path: resolve(out, `list-${size.name}.png`) });

      await row.getByRole("button", { name: "Revoke j1814-laptop" }).click();
      await page.screenshot({ path: resolve(out, `confirm-${size.name}.png`) });
      await page.locator(".ui-confirm-yes").click();
      await expect(live.locator(".ui-sp-device", { hasText: "j1814-laptop" })).toHaveCount(0, { timeout: 15_000 });
      await expect(live).toContainText("No keys");
      await page.screenshot({ path: resolve(out, `after-${size.name}.png`) });

      // The server agrees, and the revoked key no longer lists.
      const listed = await post("api-list", {});
      expect((listed.json!.keys as unknown[]).length).toBe(0);
    } finally {
      await context.close();
      await server.dispose();
    }
  });
}
