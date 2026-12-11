// SPDX-License-Identifier: AGPL-3.0-only

/**
 * "From theme" saves on the real server (#726). kayg, 2026-12-10: "I can't seem to set the accent colour to "From Theme"
 * it just reverst back? choosing any colour works though". An empty accent is the look's "From theme", and the server's
 * request decoder refused every empty string, so the save came back `invalid_request`, the tab put the old colour back and
 * said "That layout change was not saved".
 *
 * This runs against the real binary, not the test double: the double applies a layout edit with the shared reducer and
 * has no request decoder, so it would save "" even where the server refuses it.
 */
import { expect, test } from "playwright/test";
import { cache, enrol, request } from "./layout-devices";
import { watchLayout } from "./layout-observer";
import { startRealServer } from "./server";

/** The notice the tab shows when the server refused a layout edit. */
const REFUSED = "That layout change was not saved. The saved layout is back.";

test("choosing From theme for the accent is saved and survives a reload", async ({ browser }) => {
  const server = await startRealServer();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: "block" });
  try {
    const page = watchLayout(await context.newPage());
    // Only a signed-in tab is needed; the fixture host need not open a first shell.
    await enrol(page, server, { anyWindows: true });
    /** The accent the server holds for the account, read from its own layout snapshot. */
    const savedAccent = async (): Promise<unknown> => {
      const { value } = await request(server, context, "", {}, true);
      const document = value.document as { look?: { shellAppearance?: { accent?: unknown } } } | undefined;
      return document?.look?.shellAppearance?.accent;
    };
    /** Waits until the tab has no edit waiting for the server's answer. */
    const answered = async (): Promise<void> => {
      await expect.poll(async () => (await cache(page)).pending.length, { timeout: 15_000 }).toBe(0);
    };
    /** Opens Appearance and waits for its accent picker. */
    const themes = async (): Promise<void> => {
      await page.evaluate(() => { location.hash = "#/settings/themes"; });
      await expect(page.getByRole("button", { name: "From theme", exact: true })).toBeVisible({ timeout: 15_000 });
    };

    await themes();
    // A colour first, so "From theme" is a change the server has to take.
    await page.getByRole("button", { name: "Blue", exact: true }).click();
    await answered();
    await expect.poll(savedAccent, { timeout: 15_000 }).toBe("#527cda");

    await page.getByRole("button", { name: "From theme", exact: true }).click();
    await answered();
    await expect.poll(savedAccent, { timeout: 15_000, message: "the server kept the old colour" }).toBe("");
    await expect(page.getByText(REFUSED, { exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "From theme", exact: true })).toHaveAttribute("aria-pressed", "true");

    await page.reload();
    await themes();
    await expect(page.getByRole("button", { name: "From theme", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("button", { name: "Blue", exact: true })).toHaveAttribute("aria-pressed", "false");
    await expect(page.getByText(REFUSED, { exact: true })).toHaveCount(0);
  } finally {
    await context.close();
    await server.dispose();
  }
});
