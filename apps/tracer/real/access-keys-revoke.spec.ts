// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Revoking an API key from Settings → Access on a real server (#822, #580). The production server binary answers every
 * request and a production tracer build draws the page; there is no test double. A key is made through the real
 * device approval (a virtual passkey approves it), its bearer is shown to work, the page revokes it (the server's dry
 * run, then the commit that spends the review token), and the same bearer is then refused.
 *
 * Before the fix the page sent `{id, confirm_name}`, which the server's revoke body refuses (it takes only `id`,
 * `dry_run` and `review_token`), so the key stayed and its bearer kept working.
 *
 * A desktop revokes from the row's own question. A phone opens the key's page and then its review page, because a phone
 * row opens the key instead of its facts. Each size keeps screenshots of the confirm step and the result outside the
 * checkout, in `JKEYS_EVIDENCE` when it is set.
 *
 *   INFRATERNAL_BIN=... bun x playwright test -c playwright.real.config.ts real/access-keys-revoke.spec.ts
 */
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { expect, request, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";

/** Fail at the step that is stuck, not at the end of the test. */
expect.configure({ timeout: 25_000 });
test.use({ actionTimeout: 25_000 });

/** Where the screenshots go. */
const captures = process.env.JKEYS_EVIDENCE ?? tracerEvidencePath("access-keys-revoke");
/** The desktop and iPhone viewports the walk runs at. */
const sizes = [{ name: "desktop", width: 1440, height: 900 }, { name: "iphone", width: 393, height: 852 }] as const;
/** The name the command-line sign-in gives its key: the row the page must show. */
const DEVICE = "revoke-laptop";

/** The key's row in the Access keys group of `page`. */
const keyRow = (page: Page) => page.locator(".sh-access-keys-group .sh-key-item", { has: page.locator(".sh-key-name", { hasText: DEVICE }) });

for (const size of sizes) {
  test(`a real key revoked from Settings, Access stops working at ${size.name} size`, async ({ browser }) => {
    test.setTimeout(240_000);
    mkdirSync(captures, { recursive: true });
    const server = await startRealServer({});
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, viewport: { width: size.width, height: size.height }, deviceScaleFactor: 2,
      ...(size.name === "iphone" ? { hasTouch: true, isMobile: true } : {}),
    });
    // A separate client with no cookie, as a command-line tool calls the server with its key.
    const cli = await request.newContext({ baseURL: server.origin, ignoreHTTPSErrors: true });
    const page = await context.newPage();
    try {
      await enrolOwner(context, page, server, `revoke_${size.name}`);
      const post = (action: string, body: unknown) => page.evaluate(async ([a, b]) => {
        const r = await fetch(`/auth/${a as string}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) });
        return { status: r.status, json: await r.json().catch(() => undefined) as Record<string, unknown> | undefined };
      }, [action, body] as const);

      // A command-line sign-in asks for a key, and the person approves it with the passkey on the real approval page.
      const started = await post("device-start", { device: DEVICE, scopes: ["status:read"] });
      expect(started.status).toBe(200);
      const code = started.json!.user_code as string;
      const poll = started.json!.poll_token as string;
      await page.goto(`${server.origin}/?device_code=${code}`);
      await expect(page.getByText(DEVICE, { exact: true })).toBeVisible({ timeout: 30_000 });
      await page.locator(".auth-check").click();
      await page.getByRole("button", { name: "Approve with passkey" }).click();
      await expect(page.getByRole("button", { name: /Approve with passkey/ })).toBeHidden({ timeout: 30_000 });
      let bearer = "";
      await expect.poll(async () => {
        const redeemed = await post("device-redeem", { token: poll });
        if (redeemed.status === 200) bearer = redeemed.json!.api_key as string;
        return redeemed.status;
      }, { timeout: 60_000, intervals: [2_000, 4_000, 8_000] }).toBe(200);
      const status = () => cli.post("/v1/actions/server.status", { headers: { Authorization: `Bearer ${bearer}` }, data: {} });
      expect((await status()).status()).toBe(200);

      // A full load: the approval page has dropped `device_code` from its address, so a hash change alone would not start the app.
      await page.goto(server.origin);
      await page.locator(".sh-root").waitFor({ timeout: 60_000 });
      await page.evaluate(() => { location.hash = "#/settings/access"; });
      const row = keyRow(page);
      await expect(row).toHaveCount(1, { timeout: 20_000 });

      const reviews: unknown[] = [];
      page.on("request", (sent) => { if (new URL(sent.url()).pathname === "/auth/api-revoke") reviews.push(sent.postDataJSON()); });
      if (size.name === "desktop") {
        // The row asks in place, in the name the server's review gives; Revoke spends that review.
        await row.locator(".sh-key-quick-revoke").click();
        const ask = page.getByRole("group", { name: `Revoke ${DEVICE}?` });
        await expect(ask).toBeVisible();
        await page.screenshot({ path: resolve(captures, `confirm-${size.name}.png`) });
        await ask.getByRole("button", { name: "Revoke", exact: true }).click();
      } else {
        // A phone row opens the key's page; its Revoke opens the review page, which shows the server's review.
        await row.locator(".sh-key-leaf").click();
        await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/[0-9a-f]{64}$/);
        await page.getByText("Revoke key…").click();
        await expect(page.getByRole("heading", { name: `Revoke ${DEVICE}?` })).toBeVisible();
        await expect(page.locator(".ui-impact")).toContainText("Apps using this key lose access.");
        // The key ID is one 64-character word: once the page has slid in, it wraps inside the screen instead of making
        // the page scroll sideways.
        const edges = async () => {
          const box = (await page.locator(".ui-impact").boundingBox())!;
          return box.x >= 0 && box.x + box.width <= size.width;
        };
        await expect.poll(edges, { timeout: 5_000 }).toBe(true);
        await page.screenshot({ path: resolve(captures, `confirm-${size.name}.png`) });
        await page.locator(".ui-impact").getByRole("button", { name: "Revoke key", exact: true }).click();
        await expect(page).toHaveURL(/#\/settings\/access\/api-keys$/);
      }
      await expect(page.locator(".sh-access-keys-group")).toContainText("No API keys", { timeout: 15_000 });
      await page.screenshot({ path: resolve(captures, `after-${size.name}.png`) });

      // One dry run and one commit, in the server's own body shape.
      expect(reviews).toHaveLength(2);
      expect(reviews[0]).toEqual({ id: expect.any(String), dry_run: true });
      expect(reviews[1]).toEqual({ id: (reviews[0] as { id: string }).id, dry_run: false, review_token: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
      // The server agrees: the key no longer lists, and its bearer no longer authenticates.
      const listed = await post("api-list", {});
      expect(listed.status).toBe(200);
      expect((listed.json!.keys as Array<{ state: string }>).filter(({ state }) => state === "active")).toEqual([]);
      expect([401, 403]).toContain((await status()).status());
    } finally {
      await cli.dispose();
      await context.close();
      await server.dispose();
    }
  });
}
