// SPDX-License-Identifier: AGPL-3.0-only
/**
 * "Move to a new address" end to end (D478 as amended M1-M5, #784) on the real server, a production build of the
 * tracer, a real browser with a virtual passkey, and the real CLI. One server answers on two names,
 * `old.move.test` and `new.move.test`, both on port 443 behind the fixture's TLS front (one certificate for both).
 *
 *   1. The owner signs up on the old address, and the CLI signs in there (approved with the passkey).
 *   2. Settings > Move to a new address: the owner types the new name, the browser checks that it reaches this server,
 *      and the owner starts the move with one tap (M5).
 *   3. The page reloads on the old address, which now only hands the browser over (M4): it names the new address and
 *      takes the sign-in there with no tap.
 *   4. On the new address the app asks for a passkey for it before anything else (M2): one action, nothing that puts
 *      it off, a reload lands on the same card and the server refuses the app's socket. The old passkey (Related Origin
 *      Requests) unlocks the account key, then the new passkey is made: the virtual authenticator holds one more.
 *   5. The CLI, still configured for the old address, runs a command, checks the signed notice with its own key,
 *      confirms the new address and saves it.
 *   6. The owner reads who still uses the old address and ends the move early (M1) with the second tap (M5).
 *   7. The old address then only names the new one.
 *
 * WebAuthn fetches `/.well-known/webauthn` from the RP ID's host on port 443, so the proof needs port 443 and both
 * names on loopback. Run it in a private user, network and mount namespace (no host change):
 *
 *   unshare -Unm --map-current-user --keep-caps sh -c 'ip link set lo up && mount --bind "$HOSTS" /etc/hosts && \
 *     INFRATERNAL_BIN=... bun x playwright test -c playwright.real.config.ts real/move-address.spec.ts'
 *
 * where `$HOSTS` maps both names to 127.0.0.1. Keep the real uid (`--map-current-user`, not `-r`): the namespace's
 * capabilities allow port 443 and the bind mount, while a mapped root makes the server's own infraternal agent refuse
 * to start, and the app's socket then never opens. `INFRATERNAL_BIN` is the release binary of this branch (the server), and
 * `INFRATERNAL_CLI_BIN` the same build with the `test-trust-anchor` feature: release builds trust only the public bundle
 * (#483), so only that test build can trust this fixture's certificate.
 */
import { chromium, expect, test, type Page } from "playwright/test";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";
import { tracerEvidencePath } from "../test/evidence-path";

/** The address the server starts on. */
const OLD = "old.move.test";
/** The address it moves to. */
const NEW = "new.move.test";

/** Runs the CLI with a private home and the fixture certificate as its only trust root; resolves with its output. */
function cli(binary: string, home: string, ca: string, args: string[], onOutput?: (text: string) => void): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const child = spawn(binary, args, {
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: home, XDG_CONFIG_HOME: join(home, "config"), INFRATERNAL_TEST_TRUST_ANCHOR: ca },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "", stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; onOutput?.(stdout + stderr); });
  child.stderr.on("data", (chunk) => { stderr += chunk; onOutput?.(stdout + stderr); });
  return new Promise((resolve) => child.on("exit", (code) => resolve({ code, stdout, stderr })));
}

/** The server address saved for the CLI's key. */
function savedServer(home: string): string {
  const file = JSON.parse(readFileSync(join(home, "config", "infraternal", "credentials.json"), "utf8")) as { credentials: { server: string }[] };
  return file.credentials.map((entry) => entry.server).join(",");
}

/** Takes a screenshot at the current size and at an iPhone size, then restores the size. */
async function shoot(page: Page, folder: string, name: string): Promise<void> {
  await page.screenshot({ path: join(folder, `${name}-desktop.png`) });
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: join(folder, `${name}-iphone.png`) });
  if (size) await page.setViewportSize(size);
}

test("Move to a new address: start, hand over, new passkey, CLI follows, early end", async () => {
  test.setTimeout(600_000);
  const binary = process.env.INFRATERNAL_BIN;
  if (!binary) throw new Error("set INFRATERNAL_BIN to the release binary of this branch");
  const cliBinary = process.env.INFRATERNAL_CLI_BIN;
  if (!cliBinary) throw new Error("set INFRATERNAL_CLI_BIN to a build with the test-trust-anchor feature");
  const scratch = mkdtempSync(join(tmpdir(), "mv"));
  const ca = join(scratch, "ca.pem");
  const evidence = tracerEvidencePath("move-address-real");
  const server = await startRealServer({ port: 443, hostname: OLD, altHostnames: [NEW], certificate: async (pem) => { writeFileSync(ca, pem); } });
  expect(server.origin).toBe(`https://${OLD}`);
  const browser = await chromium.launch({ args: ["--ignore-certificate-errors", `--host-resolver-rules=MAP ${OLD} 127.0.0.1, MAP ${NEW} 127.0.0.1`] });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  // A stuck step fails within half a minute and names itself, instead of using up the whole test.
  context.setDefaultTimeout(30_000);
  /** Console errors and main-frame navigations, written out only when a step fails. */
  const consoleLines: string[] = [];
  try {
    const page = await context.newPage();
    page.on("console", (message) => { if (message.type() === "error" || message.type() === "warning") consoleLines.push(`${message.type()}: ${message.text()}`); });
    page.on("framenavigated", (frame) => { if (frame === page.mainFrame()) consoleLines.push(`navigated: ${frame.url().replace(/#move-handoff=.*/, "#move-handoff=…")}`); });
    const authenticator = await enrolOwner(context, page, server, "move_owner");
    /** How many passkeys the page's virtual authenticator holds. */
    const virtualPasskeys = async (): Promise<number> => (await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: authenticator.authenticatorId })).credentials.length;

    // 1. The CLI signs in on the old address; the owner approves in this page (its authenticator holds the passkey).
    let link = "", seen = "";
    const signIn = cli(cliBinary, scratch, ca, ["sign-in", `https://${OLD}`, "--scope", "keys:read"], (text) => {
      seen = text;
      link ||= new RegExp(`https://${OLD.replaceAll(".", "\\.")}/\\S*device_code=\\S+`).exec(text)?.[0] ?? "";
    });
    try { await expect.poll(() => link, { timeout: 30_000 }).not.toBe(""); }
    catch { throw new Error(`the CLI printed no approval link:\n${seen}`); }
    await page.goto(link);
    await page.getByText("I checked that this code matches the code in my terminal").click();
    await page.locator("#device-approval-approve").click();
    const signedIn = await signIn;
    expect(signedIn.code, signedIn.stderr).toBe(0);
    expect(savedServer(scratch)).toBe(`https://${OLD}`);
    await page.goto(server.origin);
    await page.locator(".sh-root").waitFor({ timeout: 60_000 });

    // 2. Settings > Move to a new address: type, check, start (tap 1).
    await page.evaluate(() => { location.hash = "#/settings/move-address/address"; });
    const shell = page.locator(".sh-root");
    const field = shell.locator("input[placeholder='infra.example.org']");
    await field.waitFor({ timeout: 20_000 });
    await shoot(page, evidence, "01-address");
    await field.fill(NEW);
    await shell.getByRole("button", { name: "Check address" }).click();
    await expect(shell.getByText("All checks passed.")).toBeVisible({ timeout: 20_000 });
    await shoot(page, evidence, "02-checks-passed");
    await shell.getByRole("button", { name: "Continue" }).click();
    await shoot(page, evidence, "03-ready");
    await shell.getByRole("button", { name: "Start move" }).click();

    // 3. The old address hands this browser over with no tap (M4): it reloads there, gets a one-use code and opens
    // the new address. It moves on in well under a second, so its card is shown in step 4b.
    await page.waitForURL(`https://${NEW}/**`, { timeout: 30_000 });
    expect(consoleLines.some((line) => line.startsWith(`navigated: https://${NEW}/#move-handoff=`))).toBe(true);

    // 4. On the new address: the required passkey for it (M2), no way around it.
    await expect(page.getByRole("heading", { name: "Make a passkey for this address" })).toBeVisible({ timeout: 30_000 });
    // The one-use code left the address bar before the first request.
    expect(page.url()).not.toContain("move-handoff");
    // One action, nothing that puts it off (owner 2026-12-09: "we shouldn't delay making new passkeys").
    const required = page.locator(".auth-card");
    // The card's only action; the "What happens" rows are list entries, not actions.
    await expect(required.getByRole("button").filter({ hasNotText: /^Tap [12]: / })).toHaveCount(1);
    await expect(required.getByRole("link")).toHaveCount(0);
    for (const word of [/later/i, /skip/i, /not now/i, /remind/i]) await expect(required.getByText(word)).toHaveCount(0);
    await shoot(page, evidence, "05-new-passkey-required");
    // A reload lands on the same card, and the server refuses the app's socket until the passkey exists.
    await page.reload();
    await expect(page.getByRole("heading", { name: "Make a passkey for this address" })).toBeVisible({ timeout: 30_000 });
    await expect(page.locator(".sh-root")).toHaveCount(0);
    // The fixture's TLS front accepts the browser's socket before it dials the server, so "open" proves nothing here:
    // a server that admits the socket speaks first (its Hello), a refused one never does and the front closes.
    const trySocket = (): Promise<string> => page.evaluate(() => new Promise<string>((resolve) => {
      const ws = new WebSocket(`wss://${location.host}/v1/ws`);
      ws.onmessage = () => { ws.close(); resolve("served"); };
      ws.onclose = () => resolve("refused");
    }));
    expect(await trySocket()).toBe("refused");
    const passkeysBefore = await virtualPasskeys();
    await page.getByRole("button", { name: "Make passkey" }).click();
    await page.locator(".sh-root").waitFor({ timeout: 60_000 });
    // The passkey was made in this step of the move: the virtual authenticator now holds one more.
    expect(await virtualPasskeys()).toBe(passkeysBefore + 1);
    // The same check now gets the server's Hello, so the refusal above was the server's.
    expect(await trySocket()).toBe("served");
    await shoot(page, evidence, "06-in-app-new-address");

    // 4b. The old address during the window (M4): it names the new address. This tab's old sign-in moved, so there is
    // nothing left to hand over and the card stays, with the way to the new address.
    const during = await context.newPage();
    await during.goto(`https://${OLD}/`);
    await expect(during.getByText(`This server now lives at ${NEW}.`)).toBeVisible();
    await expect(during.getByRole("link", { name: `Open ${NEW}` })).toBeVisible();
    await shoot(during, evidence, "04-old-address-during-move");
    expect((await during.request.get(`https://${OLD}/.well-known/webauthn`)).status()).toBe(200);
    await during.close();

    // 5. The CLI still names the old address. One command: it checks the signed notice, confirms, saves.
    const followed = await cli(cliBinary, scratch, ca, ["keys", "list", "--json"]);
    expect(followed.code, followed.stderr).toBe(0);
    expect(followed.stderr).toContain(`This server moved to https://${NEW}. Saved the new address.`);
    expect(savedServer(scratch)).toBe(`https://${NEW}`);
    const after = await cli(cliBinary, scratch, ca, ["keys", "list", "--json"]);
    expect(after.code, after.stderr).toBe(0);
    expect(after.stderr).not.toContain("moved");
    writeFileSync(join(evidence, "cli.txt"), `first call (old address saved):\n${followed.stderr}\nsaved: ${savedServer(scratch)}\nsecond call:\n${after.stderr || "(no notice)"}\n`);

    // 6. The roster, who loses access, and the early end (M1) with tap 2 (M5).
    await page.evaluate(() => { location.hash = "#/settings/move-address/moving"; });
    await expect(shell.getByText("Move window", { exact: true }).first()).toBeVisible({ timeout: 20_000 });
    await shoot(page, evidence, "07-moving-roster");
    await shell.getByRole("button", { name: "End move window…" }).click();
    await expect(shell.getByText("Who loses access")).toBeVisible();
    await shoot(page, evidence, "08-end-review");
    await shell.getByRole("button", { name: "End move window", exact: true }).click();
    await expect(shell.getByText("The move is finished.")).toBeVisible({ timeout: 30_000 });
    await shoot(page, evidence, "09-ended");

    // 7. The old address now only names the new one.
    const old = await context.newPage();
    await old.goto(`https://${OLD}/`);
    await expect(old.getByRole("heading", { name: `This server moved to ${NEW}` })).toBeVisible({ timeout: 30_000 });
    await shoot(old, evidence, "10-old-address-after-end");
    expect((await old.request.get(`https://${OLD}/.well-known/webauthn`)).status()).toBe(404);
  } catch (error) {
    // What each page showed when a step failed, for the issue.
    for (const [index, open] of context.pages().entries()) {
      await open.screenshot({ path: join(evidence, `failed-page-${index}.png`) }).catch(() => undefined);
      const text = await open.evaluate(() => `${location.href}\n${document.body.innerText}`).catch(() => "(unreadable)");
      writeFileSync(join(evidence, `failed-page-${index}.txt`), text);
    }
    writeFileSync(join(evidence, "failed-console.txt"), consoleLines.join("\n"));
    throw error;
  } finally {
    try { await context.close(); await browser.close(); }
    finally { await server.dispose(); rmSync(scratch, { recursive: true, force: true }); }
  }
});
