// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A user-mode (rootless) host, end to end, on a real server and a real SSH login to this machine's own account (#795).
 *
 * The owner asked for user services to "work as well as system wide service, except of course subject to permission
 * limitations". This spec installs one the way a person does: it signs up the owner with a virtual passkey, unlocks host
 * connections, and adds `$USER@127.0.0.1` through Add host with "Install as user". Then it checks the installed user
 * service from the account's side: the unit, linger, `status`, a restart, and `uninstall`.
 *
 * The install is real: it writes `~/.local/share/infraternal`, `~/.local/bin/infraternal` and
 * `~/.config/systemd/user/infraternal-agent.service` in the account that runs the spec. So it runs only when
 * `USER_MODE_HOST_E2E=1` says this account is a disposable build account with no install of its own, and it removes
 * the install at the end. `USER_MODE_HOLD_FILE` keeps the server and host running while that file exists, for checks
 * by hand from another shell.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";
import { startHost } from "./ssh-host";

/** The spec runs only when asked: it installs a real user service into the account that runs it. */
const enabled = process.env.USER_MODE_HOST_E2E === "1";
/** The account's real home, where a user-mode install puts its unit, launcher and data. */
const home = homedir();
/** The launcher a user-mode install puts on the account's PATH. */
const launcher = join(home, ".local/bin/infraternal");
/** The user unit a user-mode install writes; the spec refuses to start if one is already there. */
const unitFile = join(home, ".config/systemd/user/infraternal-agent.service");

/** Run `systemctl --user` and return its trimmed standard output, whatever its exit status. */
function userctl(...args: string[]): string {
  return spawnSync("systemctl", ["--user", ...args], { encoding: "utf8", timeout: 30_000 }).stdout.trim();
}

/** Run the installed CLI as this account with `--json` and parse its envelope. */
function cli(...args: string[]): { status: number | null; json: Record<string, unknown> | undefined; text: string } {
  const run = spawnSync(launcher, [...args, "--json"], { encoding: "utf8", timeout: 120_000, env: { ...process.env, PATH: `${join(home, ".local/bin")}:/usr/bin:/bin` } });
  let json: Record<string, unknown> | undefined;
  try { json = JSON.parse(run.stdout) as Record<string, unknown>; } catch { json = undefined; }
  return { status: run.status, json, text: `${run.stdout}\n${run.stderr}` };
}

test.skip(!enabled, "installs a real user service into this account; set USER_MODE_HOST_E2E=1 on a disposable build account");

test("a user-mode host installs, survives a restart, reports itself and uninstalls (#795)", async ({ browser }) => {
  test.setTimeout(900_000);
  expect(existsSync(unitFile), "this account already has an infraternal user service; refuse to touch it").toBe(false);
  const evidence = tracerEvidencePath("user-mode-795");
  mkdirSync(evidence, { recursive: true });
  // The host's infraternal agent verifies the fixture server's self-signed HTTPS certificate through the test trust
  // anchor of a `test-trust-anchor` build, handed to the SSH sessions setup runs in.
  const anchor = join(evidence, "server-ca.pem");
  const server = await startRealServer({
    remoteListen: `127.0.0.1:${Number(process.env.TRACER_TEST_PORT ?? 4444) + 1000}`,
    certificate: async (pem) => { writeFileSync(anchor, pem, { mode: 0o600 }); },
  });
  const host = await startHost({ realHome: true, env: { INFRATERNAL_TEST_TRUST_ANCHOR: anchor } });
  // The installed user service is started by the account's own manager, not the SSH session, so the manager carries
  // the anchor too until the end of this run. Only a `test-trust-anchor` build reads the variable.
  userctl("set-environment", `INFRATERNAL_TEST_TRUST_ANCHOR=${anchor}`);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const record: Record<string, unknown> = {};
  try {
    await enrolOwner(context, page, server, "user_mode");
    await page.evaluate(() => { location.hash = "#/mesh/add-host"; });
    const wizard = page.locator(".ah-float");
    // A fresh server has no certificate authority yet: the card creates it with the owner's passkey first.
    const authority = page.locator(".ah-page[data-page='authority']");
    await expect(authority.or(page.locator(".ah-page[data-page='discovery']"))).toBeVisible({ timeout: 30_000 });
    if (await authority.isVisible()) await wizard.getByRole("button", { name: "Confirm with passkey" }).click();
    await expect(page.locator(".ah-page[data-page='discovery']")).toBeVisible({ timeout: 60_000 });
    await page.locator(".ui-chip-text").click();
    await page.keyboard.type(`${process.env.USER ?? "infraternal"}@127.0.0.1:${host.port} `, { delay: 5 });
    await wizard.getByRole("button", { name: "Continue", exact: true }).click();
    // The card's questions come in an order that depends on the host (a new key, how to sign in, root or user). Answer
    // whichever it asks until it says Ready; anything else for five minutes is a failure, reported with its text.
    const trust = wizard.getByRole("button", { name: "Trust and continue" });
    const keyOption = wizard.getByText("Use a key from your computer");
    const asUser = wizard.getByRole("button", { name: "Install as user" });
    const ready = wizard.getByText("Ready. The host is in your sidebar.");
    let signedIn = false;
    const deadline = Date.now() + 300_000;
    while (!(await ready.isVisible())) {
      if (Date.now() > deadline) {
        await wizard.locator(".ah-details summary").click({ timeout: 3_000 }).catch(() => undefined);
        await page.screenshot({ path: join(evidence, "add-host-stuck.png") });
        throw new Error(`Add host did not finish; the card shows: ${(await wizard.innerText()).replace(/\s+/g, " ").slice(0, 800)}`);
      }
      const createAuthority = wizard.getByRole("button", { name: "Confirm with passkey" });
      // Short click bounds: a control that is shown but not yet enabled is tried again on the next pass.
      const press = async (label: string, run: () => Promise<void>): Promise<boolean> => {
        try { await run(); console.log(`add host: ${label}`); return true; } catch { return false; }
      };
      if (await createAuthority.isVisible() && await press("create the certificate authority", () => createAuthority.click({ timeout: 5_000 }))) continue;
      if (await trust.isVisible() && await press("trust the host key", () => trust.click({ timeout: 5_000 }))) continue;
      if (!signedIn && await keyOption.isVisible() && await press("sign in with a key", async () => {
        await keyOption.click({ timeout: 5_000 });
        await wizard.locator("[data-secret='key']").fill(host.privateKey, { timeout: 5_000 });
        await wizard.getByRole("button", { name: "Sign in", exact: true }).click({ timeout: 5_000 });
      })) { signedIn = true; continue; }
      // Leftovers of an earlier unfinished setup on this account (a run cut off mid-install) are removed the way a
      // person removes them: the card's own Start fresh.
      const fresh = wizard.getByRole("button", { name: "Start fresh" });
      if (await fresh.isVisible() && await press("start fresh", () => fresh.click({ timeout: 5_000 }))) continue;
      if (await asUser.isVisible() && await press("install as user", () => asUser.click({ timeout: 5_000 }))) continue;
      // A failed step is final for this spec: report it now with the card's details, not after the deadline.
      if (await wizard.locator(".ah-foot").getByRole("button", { name: "Retry", exact: true }).isVisible()) {
        await wizard.locator(".ah-details summary").click({ timeout: 3_000 }).catch(() => undefined);
        await page.screenshot({ path: join(evidence, "add-host-failed.png") });
        throw new Error(`Add host failed; the card shows: ${(await wizard.innerText()).replace(/\s+/g, " ").slice(0, 1200)}`);
      }
      // sleep: poll the card for its next question
      await page.waitForTimeout(1_000);
    }
    await page.screenshot({ path: join(evidence, "add-host-ready.png") });

    // The installed user service, as the account sees it.
    record.unit = userctl("cat", "infraternal-agent.service");
    expect(userctl("is-enabled", "infraternal-agent.service")).toBe("enabled");
    expect(userctl("is-active", "infraternal-agent.service")).toBe("active");
    record.linger = execFileSync("loginctl", ["show-user", String(process.getuid?.()), "-p", "Linger", "--value"], { encoding: "utf8" }).trim();
    const status = cli("status");
    record.status = status.json ?? status.text;
    expect(status.status, status.text).toBe(0);

    // A restart by the account's own manager comes back connected.
    const before = userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service");
    userctl("restart", "infraternal-agent.service");
    await expect.poll(() => userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service"), { timeout: 30_000 }).not.toBe(before);
    await expect.poll(() => cli("status").status, { timeout: 60_000 }).toBe(0);

    const hold = process.env.USER_MODE_HOLD_FILE;
    if (hold) {
      writeFileSync(join(evidence, "server.json"), JSON.stringify({ origin: server.origin, dataDir: server.dataDir, port: host.port }));
      while (existsSync(hold)) await new Promise((resolve) => setTimeout(resolve, 2_000)); // sleep: hand-check window, ended by removing the file
    }

    const removal = cli("uninstall", "--yes");
    record.uninstall = removal.json ?? removal.text;
    expect(removal.status, removal.text).toBe(0);
    expect(existsSync(unitFile)).toBe(false);
    expect(existsSync(join(home, ".local/share/infraternal"))).toBe(false);
  } finally {
    userctl("unset-environment", "INFRATERNAL_TEST_TRUST_ANCHOR");
    writeFileSync(join(evidence, "record.json"), JSON.stringify(record, null, 2));
    try { await context.close(); }
    finally { host.stop(); await server.dispose(); }
  }
});
