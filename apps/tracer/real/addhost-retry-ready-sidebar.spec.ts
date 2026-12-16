// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Add host after an interrupted setup, end to end on a real server and a real SSH login to this machine's own account
 * (#807, found by #795).
 *
 * A server restart in the middle of an install leaves the host with leftovers and the certificate authority locked. A
 * person then unlocks, signs in again, chooses Start fresh and finishes. This spec walks exactly that, with a key sent
 * once (D274), and pins three things on the way:
 *
 * 1. A key that was already used is never met with a generic failure: the card says plainly that the key was used and
 *    asks for it again (its "Sign in again" page).
 * 2. On Ready every segment of the host's progress bar is filled, like its five ticked steps.
 * 3. Once the card hands the host over, the sidebar lists it (Console counts its first session) without any Unlock,
 *    and no "server restarted" toast offers an unlock that already happened.
 *
 * The install is real and lands in the account that runs the spec (see `user-mode-host.spec.ts`), so it runs only with
 * `USER_MODE_HOST_E2E=1` on a disposable build account, and removes the install at the end. Screenshots of each page go
 * to the evidence directory `addhost-807/`, at the viewport `ADDHOST_807_VIEWPORT` names (`desktop` or `phone`).
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { devices, expect, test, type Locator } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";
import { startHost } from "./ssh-host";

/** The spec runs only when asked: it installs a real user service into the account that runs it. */
const enabled = process.env.USER_MODE_HOST_E2E === "1";
/** `phone` runs the flow at iPhone size with touch; anything else is a desktop window. */
const phone = process.env.ADDHOST_807_VIEWPORT === "phone";
/** The account's real home: a user-mode install writes its launcher and unit here, as on a person's machine. */
const home = homedir();
/** The launcher a user-mode install leaves; `finally` runs its `uninstall --agent --yes` so the next run starts clean. */
const launcher = join(home, ".local/bin/infraternal");
/** The user service a user-mode install creates; the spec refuses to start if one already exists. */
const unitFile = join(home, ".config/systemd/user/infraternal-agent.service");

/** Run `systemctl --user` and return its trimmed standard output, whatever its exit status. */
function userctl(...args: string[]): string {
  return spawnSync("systemctl", ["--user", ...args], { encoding: "utf8", timeout: 30_000 }).stdout.trim();
}

/** The card's visible text on one line, for the log and failure messages. */
async function cardText(wizard: Locator): Promise<string> {
  return (await wizard.innerText().catch(() => "")).replace(/\s+/g, " ").slice(0, 1200);
}

test.skip(!enabled, "installs a real user service into this account; set USER_MODE_HOST_E2E=1 on a disposable build account");

test(`a key used once, Start fresh, Ready and the sidebar after a server restart mid-install (#807, ${phone ? "phone" : "desktop"})`, async ({ browser }) => {
  test.setTimeout(1_200_000);
  expect(existsSync(unitFile), "this account already has an infraternal user service; refuse to touch it").toBe(false);
  const evidence = tracerEvidencePath(`addhost-807/${phone ? "phone" : "desktop"}`);
  mkdirSync(evidence, { recursive: true });
  const anchor = join(evidence, "server-ca.pem");
  const server = await startRealServer({
    remoteListen: `127.0.0.1:${Number(process.env.TRACER_TEST_PORT ?? 4444) + 1000}`,
    certificate: async (pem) => { writeFileSync(anchor, pem, { mode: 0o600 }); },
  });
  const host = await startHost({ realHome: true, env: { INFRATERNAL_TEST_TRUST_ANCHOR: anchor } });
  userctl("set-environment", `INFRATERNAL_TEST_TRUST_ANCHOR=${anchor}`);
  const context = await browser.newContext({
    ...(phone ? devices["iPhone 13"] : { viewport: { width: 1440, height: 900 } }),
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  const log: string[] = [];
  const note = (line: string): void => { log.push(`${new Date().toISOString()} ${line}`); console.log(`add host: ${line}`); };
  let shot = 0;
  const capture = async (name: string): Promise<void> => { await page.screenshot({ path: join(evidence, `${String(++shot).padStart(3, "0")}-${name}.png`) }); };
  try {
    await enrolOwner(context, page, server, "addhost_807");
    // Records what the progress row looks like two frames after the summary first says Ready, for bug 2 below.
    await page.evaluate(() => {
      const observer = new MutationObserver(() => {
        if (!document.querySelector(".ah-summary")?.textContent?.startsWith("Ready.")) return;
        observer.disconnect();
        requestAnimationFrame(() => requestAnimationFrame(() => {
          (window as unknown as { readyFrame: unknown }).readyFrame = {
            ticks: document.querySelectorAll(".ah-run .ah-stage-row[data-state='done']").length,
            segments: [...document.querySelectorAll<HTMLElement>(".ah-run .ah-seg > span")].map((span) => ({ state: span.dataset.state, color: getComputedStyle(span).backgroundColor })),
          };
        }));
      });
      observer.observe(document.body, { subtree: true, childList: true, characterData: true });
    });
    await page.evaluate(() => { location.hash = "#/mesh/add-host"; });
    const wizard = page.locator(".ah-float");
    const authority = page.locator(".ah-page[data-page='authority']");
    await expect(authority.or(page.locator(".ah-page[data-page='discovery']"))).toBeVisible({ timeout: 30_000 });
    if (await authority.isVisible()) await wizard.getByRole("button", { name: "Confirm with passkey" }).click();
    await expect(page.locator(".ah-page[data-page='discovery']")).toBeVisible({ timeout: 60_000 });
    await page.locator(".ui-chip-text").click();
    await page.keyboard.type(`${process.env.USER ?? "infraternal"}@127.0.0.1:${host.port} `, { delay: 5 });
    await wizard.getByRole("button", { name: "Continue", exact: true }).click();

    const keyOption = wizard.getByText("Use a key from your computer");
    const signIn = async (): Promise<void> => {
      await keyOption.click({ timeout: 5_000 });
      await wizard.locator("[data-secret='key']").fill(host.privateKey, { timeout: 5_000 });
      await wizard.getByRole("button", { name: "Sign in", exact: true }).click({ timeout: 5_000 });
    };
    /** Short click bounds: a control that is shown but not yet enabled is tried again on the next pass. */
    const press = async (label: string, run: () => Promise<void>): Promise<boolean> => {
      try { await run(); note(label); return true; } catch { return false; }
    };
    const ready = page.locator(".ah-summary").filter({ hasText: "Ready. The host is in your sidebar." });
    let restarted = false;
    let keyUses = 0;
    let freshDone = false;
    let lastPage = "";
    const deadline = Date.now() + 900_000;
    while (!(await ready.isVisible())) {
      if (Date.now() > deadline) { await capture("stuck"); throw new Error(`Add host did not finish; the card shows: ${await cardText(wizard)}`); }
      const pageName = await wizard.locator(".ah-page").last().getAttribute("data-page").catch(() => null) ?? "";
      if (pageName && pageName !== lastPage) { lastPage = pageName; note(`page ${pageName}: ${await cardText(wizard)}`); await capture(pageName); }
      // The interruption: restart the server while the infraternal agent is being installed, once.
      if (!restarted && await page.locator(".ah-run .ah-stage-row[data-stage='install'][data-state='running']").isVisible()) {
        restarted = true;
        await capture("installing");
        note("restart the server mid-install");
        await server.restart();
        continue;
      }
      // A fresh server creates its certificate authority with the owner's passkey before the first host.
      const createAuthority = wizard.locator(".ah-foot [data-ah='unlock-authority']");
      if (await createAuthority.isVisible() && await press("confirm device connections with the passkey", () => createAuthority.click({ timeout: 5_000 }))) continue;
      const trust = wizard.getByRole("button", { name: "Trust and continue" });
      if (await trust.isVisible() && await press("trust the host key", () => trust.click({ timeout: 5_000 }))) continue;
      if (pageName === "choose" && await keyOption.isVisible()) {
        // The second time round the card must say why: the key was sent once and is gone (bug 1).
        if (keyUses > 0) await expect(page.locator(".ah-page[data-page='choose'] .ah-lede")).toContainText(/used once/);
        if (await press(`sign in with the key (use ${keyUses + 1})`, signIn)) { keyUses++; continue; }
      }
      const unlock = wizard.locator("[data-ah='unlock-retry']");
      if (await unlock.isVisible() && await press("unlock from the card", () => unlock.click({ timeout: 5_000 }))) continue;
      const fresh = wizard.locator(".ah-foot [data-ah='start-fresh']");
      if (await fresh.isVisible() && await press("start fresh", () => fresh.click({ timeout: 5_000 }))) { freshDone = true; continue; }
      const asUser = wizard.getByRole("button", { name: "Install as user" });
      if (await asUser.isVisible() && await press("install as user", () => asUser.click({ timeout: 5_000 }))) continue;
      // After the restart the key is gone: the card must say so and ask for it again (bug 1), never offer a plain Retry.
      const retry = wizard.locator(".ah-foot [data-ah='retry']");
      const retryLabel = await retry.isVisible() ? (await retry.innerText().catch(() => "")).trim() : "";
      if (retryLabel === "Sign in again") {
        await expect(wizard.locator(".ah-page[data-page='failure']")).toContainText("Your key was sent once and isn't kept");
        await capture("sign-in-again");
        // The interrupted attempt's setup lock is released within minutes; a person waits rather than retrying at once.
        // sleep: give the leftover setup lock time to release before the next try
        if (await wizard.locator(".ah-page[data-page='failure'] .ah-title").filter({ hasText: "Setup is running" }).isVisible()) await page.waitForTimeout(20_000);
        if (await press("sign in again from the failure page", () => retry.click({ timeout: 5_000 }))) continue;
      }
      // A failure page with a plain Retry is the generic dead end this spec exists to rule out.
      if (retryLabel === "Retry" || retryLabel === "Try again") {
        await wizard.locator(".ah-details summary").click({ timeout: 3_000 }).catch(() => undefined);
        await capture("failed");
        throw new Error(`Add host failed; the card shows: ${await cardText(wizard)}`);
      }
      // sleep: poll the card for its next question
      await page.waitForTimeout(500);
    }
    note(`ready (restarted=${restarted}, key uses=${keyUses}, start fresh=${freshDone})`);
    expect(restarted, "the server restart mid-install happened").toBe(true);

    // Bug 2: the bar agrees with the ticks in the first frames a person sees, not only after a colour change has played.
    // The page recorded the segments two frames after the summary first said Ready (the card closes itself 0.7 s later).
    const first = await page.waitForFunction(() => (window as unknown as { readyFrame?: unknown }).readyFrame, undefined, { timeout: 5_000 }).then((handle) => handle.jsonValue()) as { ticks: number; segments: { state: string | undefined; color: string }[] };
    note(`ready frame: ${JSON.stringify(first)}`);
    expect(first.ticks, "every step is ticked").toBe(5);
    expect(first.segments.map((segment) => segment.state)).toEqual(["done", "done", "done", "done", "done"]);
    expect(new Set(first.segments.map((segment) => segment.color)).size, "all five segments are painted the done colour at once").toBe(1);
    await capture("ready");

    // Bug 3: once the card hands the host over, the sidebar lists it (its first session) without any Unlock, and no
    // toast offers an unlock that already happened. The row is named by the server's record of the host.
    // The host's first session sits under Console, which counts it; opening Console lists the session by the host.
    const sidebar = page.locator(".sh-sidebar");
    const consoleRow = sidebar.locator(".bm-head").filter({ hasText: "Console" });
    try {
      if (phone) {
        // The card closes itself 0.7 s after Ready; Done closes it if it is still up. On a phone the sidebar opens from
        // the bottom pill's sidebar button (the header toggle is not tappable at this size), found by its accessible
        // name as a person sees it.
        const done = wizard.locator(".ah-foot [data-ah='finish']");
        if (await done.isVisible().catch(() => false)) await done.click({ timeout: 5_000 }).catch(() => undefined);
        await expect(wizard).toBeHidden({ timeout: 15_000 });
        await page.getByRole("button", { name: /^Show (sidebar|hosts)/ }).first().click({ timeout: 15_000 });
      }
      await expect(consoleRow).toContainText("1", { timeout: 30_000 });
      await consoleRow.click();
      await expect(sidebar.locator(".bm-leaf").filter({ hasText: "shell" }).first()).toBeVisible({ timeout: 10_000 });
    } finally {
      note(`at ${page.url()}; buttons: ${(await page.locator("button:visible").evaluateAll((all) => all.map((b) => b.getAttribute("aria-label") ?? b.textContent?.trim() ?? "")).catch(() => [])).join(" | ")}`);
      note(`sidebar: ${(await sidebar.innerText().catch(() => "")).replace(/\s+/g, " ")}`);
      note(`toasts: ${(await page.locator(".ui-toast").allInnerTexts()).join(" | ")}`);
      await capture("sidebar");
    }
    await expect(page.locator(".ui-toast").filter({ hasText: "server restarted" })).toHaveCount(0);
    await expect(sidebar.getByText("Unlock to connect")).toHaveCount(0);
  } finally {
    writeFileSync(join(evidence, "flow.log"), log.join("\n") + "\n");
    try {
      // The install is removed even when the flow failed part-way: a later run must start clean.
      if (existsSync(launcher)) spawnSync(launcher, ["uninstall", "--agent", "--yes"], { encoding: "utf8", timeout: 120_000, env: { ...process.env, PATH: `${join(home, ".local/bin")}:/usr/bin:/bin` } });
      userctl("unset-environment", "INFRATERNAL_TEST_TRUST_ANCHOR");
      await context.close();
    } finally { host.stop(); await server.dispose(); }
  }
});
