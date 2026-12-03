// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises the real shell entry points against the signed-in protocol test double. */
import { expect, test } from "playwright/test";

/** The preview flag selects the existing product transport over the test double. */
const fixture = "/?mock=1&proto=product&fresh=1&theme=ink";

test("the device-local rollout opens Console, adopts a new session, and supports browser Back", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.goto(fixture);
  await expect(page.locator(".sh-root")).toHaveCount(0);

  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`${fixture}&shell-test=1#/console`);
  const shell = page.locator(".sh-root");
  await expect(shell.locator("[data-window-id][aria-current]")).toHaveAttribute("aria-label", "Console", { timeout: 15000 });
  await shell.getByRole("option", { name: "New terminal", exact: true }).first().click();
  await expect(page).toHaveURL(/#\/console\/terminal\//);
  const terminal = shell.locator("[data-interactive][aria-current]");
  await expect(terminal.locator(".terminal-host")).toBeVisible();
  const slot = await terminal.getAttribute("data-window-id");
  expect(slot).toBeTruthy();
  await terminal.locator(".ui-window-pill").click();
  await expect(page.getByRole("menuitem", { name: "Send all keys to the terminal" })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.evaluate(() => { location.hash = "#/settings/connection"; });
  await expect(shell.getByRole("heading", { name: "Connection", exact: true })).toBeVisible();
  await expect(shell.getByText("Via coordinator")).toBeVisible();
  await page.goBack();
  await expect(terminal).toHaveAttribute("data-window-id", slot!);
});

test("the compact dock keeps one existing mount across window steps", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 852 });
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`${fixture}#/console`);
  const shell = page.locator(".sh-root[data-phone]");
  await shell.getByRole("option", { name: "New terminal", exact: true }).first().click();
  const terminal = shell.locator("[data-interactive]");
  await expect(page).toHaveURL(/#\/console\/terminal\//);
  await expect(terminal.locator(".terminal-host")).toBeVisible();
  const slot = await terminal.getAttribute("data-window-id");
  // The machine pill opens the window menu, not a list of windows (J1751, owner, 2026-12-03: one pill, one meaning); the bar's strip steps through them.
  await shell.locator(".sh-dock .sh-actions-strip").getByRole("button", { name: "Previous window" }).click();
  await expect(terminal).toBeHidden();
  await shell.locator(".sh-dock .sh-actions-strip").getByRole("button", { name: "Next window" }).click();
  await expect(terminal).toHaveAttribute("data-window-id", slot!);
  await expect(terminal.locator(".terminal-host")).toBeVisible();
});

test("a changed browser account releases its shell, saved drawing, and route", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let account = "old-account";
  await page.route("**/auth/session", (route) => route.fulfill({ json: {
    user_id: account, hostname: "qa", username: account, display_name: "QA account", device: "qa", fresh: 1,
  } }));
  await page.goto(`${fixture}#/settings/connection`);
  await expect(page.locator(".sh-root").getByRole("heading", { name: "Connection" })).toBeVisible({ timeout: 15000 });
  await page.evaluate(() => {
    localStorage.setItem("tracer.sessions.old-account", "[]");
    localStorage.setItem("tracer.sessions.other-account", "[]");
  });
  account = "new-account";
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(page.locator(".sh-root")).toHaveCount(0);
  expect(new URL(page.url()).hash).toBe("");
  expect(await page.evaluate(() => localStorage.getItem("tracer.sessions.old-account"))).toBeNull();
  expect(await page.evaluate(() => localStorage.getItem("tracer.sessions.other-account"))).toBe("[]");
});

test("sign-out removes the shell route from the current history entry", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/logout", (route) => route.fulfill({ json: { ok: true } }));
  await page.goto(`${fixture}#/settings/connection`);
  const shell = page.locator(".sh-root");
  await expect(shell.getByRole("heading", { name: "Connection" })).toBeVisible({ timeout: 15000 });
  await shell.locator(".ui-sidebar-user").click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await page.locator(".ui-confirm-yes").click();
  await expect(shell).toHaveCount(0);
  expect(new URL(page.url()).hash).toBe("");
});

test("opted-in Search opens and releases its catalogue with the palette", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`${fixture}#/console`);
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 15000 });
  await page.keyboard.press("Control+Shift+K");
  const search = page.getByRole("searchbox");
  const goTo = page.locator("#palette-group-go-to");
  await expect(goTo).toBeVisible();
  await expect(page.locator("#palette-group-settings")).toBeVisible();
  expect(await goTo.evaluate((item) => Boolean(item.compareDocumentPosition(document.getElementById("palette-group-settings")!) & Node.DOCUMENT_POSITION_FOLLOWING))).toBe(true);
  await search.fill("Window materials");
  await expect(page.getByRole("option", { name: /Window materials/ }).first()).toBeVisible();
  await search.press("Escape");
  await expect(search).toBeHidden();
  await expect.poll(() => page.workers().some((worker) => worker.url().includes("search.worker"))).toBe(false);

  await page.keyboard.press("Control+Shift+K");
  await search.fill("Docs");
  const section = page.locator('[role="option"][data-action="shell:go:docs"]');
  await expect(section).toBeVisible();
  await expect(page.locator("#palette").getByText("Go to", { exact: true })).toBeVisible();
  await section.click();
  await expect(page).toHaveURL(/#\/docs(?:\/|$)/);
});
