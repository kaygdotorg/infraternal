// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises the real shell entry points against the signed-in protocol test double. */
import { expect, test, type Page } from "playwright/test";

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

/**
 * What a signed-out page must show: the sign-in screen, and none of the shell, its windows, its palette or its notices.
 * The sign-out tests below call it so a logout that leaves signed-in screens behind fails them.
 */
async function expectSignedOut(page: Page): Promise<void> {
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible({ timeout: 10_000 });
  await expect(page.locator(".sh-root, .ui-window, .sh-sidebar, #palette, .ui-toast, .ui-confirm-tip, .ui-anchored-popover")).toHaveCount(0);
}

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
  await expectSignedOut(page);
  expect(new URL(page.url()).hash).toBe("");
});

/**
 * The logout reply names the browser profiles to revoke (#580), and the page hands exactly those IDs to the
 * extension, from the tab that signed out and after a reload. The profile store here stands in for the extension's,
 * shared by every document of the context; an unrelated profile must stay enabled.
 */
for (const entry of ["second tab", "reload"] as const) {
  test(`shell sign-out from a ${entry} revokes only the browser profiles the server names`, async ({ context, page }) => {
    const profile = "p".repeat(43);
    const unrelated = "u".repeat(43);
    await page.request.post("/__mock/reset");
    await context.addInitScript(() => {
      localStorage.setItem("tracer.app-shell", "on");
      // Simulate the extension-owned profile store shared by both page documents.
      window.addEventListener("message", ({ source, origin, data, ports }) => {
        if (source !== window || origin !== location.origin || data?.channel !== "infraternal-browser-peer") return;
        if (data.request?.type !== "signed-out" || !ports[0]) return;
        localStorage.setItem("test-extension-stop", JSON.stringify(data.request.ids ?? []));
        for (const id of data.request.ids ?? []) localStorage.removeItem(`test-extension-profile:${id}`);
        ports[0].postMessage({ type: "result", result: {} });
        ports[0].close();
      });
    });
    const url = `${fixture}#/settings/connection`;
    await page.goto(url);
    await expect(page.locator(".sh-root").getByRole("heading", { name: "Connection" })).toBeVisible({ timeout: 15000 });
    await page.evaluate(([selected, other]) => {
      localStorage.setItem(`test-extension-profile:${selected}`, "enabled");
      localStorage.setItem(`test-extension-profile:${other}`, "enabled");
    }, [profile, unrelated]);
    const signingOut = entry === "second tab" ? await context.newPage() : page;
    try {
      if (entry === "reload") await signingOut.reload();
      else await signingOut.goto(url);
      const shell = signingOut.locator(".sh-root");
      await expect(shell.getByRole("heading", { name: "Connection" })).toBeVisible({ timeout: 15000 });
      await signingOut.route("**/auth/logout", async (route) => {
        const result = await route.fetch();
        await route.fulfill({ response: result, json: { ok: true, extension_profile_ids: [profile] } });
      });
      await shell.locator(".ui-sidebar-user").click();
      await signingOut.getByRole("menuitem", { name: "Sign out" }).click();
      await signingOut.locator(".ui-confirm-yes").click();
      await expect(shell).toHaveCount(0);
      await expectSignedOut(signingOut);
      const stored = await signingOut.evaluate(([selected, other]) => ({
        request: localStorage.getItem("test-extension-stop"),
        selected: localStorage.getItem(`test-extension-profile:${selected}`),
        other: localStorage.getItem(`test-extension-profile:${other}`),
      }), [profile, unrelated]);
      expect(stored).toEqual({ request: JSON.stringify([profile]), selected: null, other: "enabled" });
    } finally {
      if (signingOut !== page) await signingOut.close();
    }
  });
}

/**
 * Search lists its rows on open, and keeps one search worker from open to open (#1090): the worker that answered the first
 * open is never closed, and it is the only one when the palette opens again.
 */
test("opted-in Search opens with its rows and keeps one search worker between opens", async ({ page }) => {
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
  const searchWorkers = () => page.workers().filter((worker) => worker.url().includes("search.worker"));
  const [first, ...others] = searchWorkers();
  expect(others).toHaveLength(0);
  let firstClosed = false;
  first!.on("close", () => { firstClosed = true; });
  await search.press("Escape");
  await expect(search).toBeHidden();

  await page.keyboard.press("Control+Shift+K");
  await search.fill("Docs");
  const section = page.locator('[role="option"][data-action="shell:go:docs"]');
  await expect(section).toBeVisible();
  await expect(page.locator("#palette").getByText("Go to", { exact: true })).toBeVisible();
  // The same worker answered the second open; none was closed and none was started.
  expect(searchWorkers()).toEqual([first]);
  expect(firstClosed).toBe(false);
  await section.click();
  await expect(page).toHaveURL(/#\/docs(?:\/|$)/);
});
