// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The census of the removed entries on a real server and a production build (#1140, #1141, plan r3 §5.2).
 *
 * The server no longer adds a device over SSH and no longer raises a device's infraternal agent to the system service.
 * Their web entries ("Add devices", "Allow full access on <device>") went with them. This spec proves, in the real page,
 * that nothing a person can reach still calls their routes or asks for a passkey on their behalf.
 *
 * One probe, installed before any page script runs, counts what the page does:
 * - `navigator.credentials.get` and `.create` (passkey calls);
 * - every `fetch` (method and path);
 * - every WebSocket the page constructs (path) and every `send` on one (the socket's path).
 * Playwright's own request and WebSocket logs are kept beside it, so a call that slipped past the in-page hooks is seen too.
 *
 * - **Positive control.** An ordinary join: `infraternal up` runs as a second computer, prints its join link on its
 *   terminal, and the owner approves that link in this page. The tab's signer answers the join (`answer_join`), so the
 *   probe must see the passkey tap and the approval requests, and `up` must finish with the device joined. A probe
 *   that watched nothing would fail here instead of passing the census.
 * - **The census.** In the same build, with the same probe: the device's page in Console, the window menu, Mesh and its
 *   access line ("Access rules"), Settings access, the old Add devices address, and the palette searches that used to
 *   find the removed entries. That walk makes zero passkey calls and zero requests to any removed route, while the probe
 *   proves it was live in that same document (the page's own server socket was seen opening and sending).
 *
 * The join needs the private network namespace of `scripts/verify-up-approval-namespace` (the CLI on its own veth, a
 * private root with trusted sudo and systemctl stand-ins): it reads the same `UP_*` variables and throws without them,
 * as `up-approval.spec.ts` does. Run it in its own namespace run, never in the same one as `up-approval.spec.ts`: both
 * install the device into the one private root. Screenshots go to the browser evidence folder
 * (`tracerEvidencePath("removed-entries-census")`), never into the checkout. The join link is a secret: it is never
 * logged, and a failure message removes it and the QR code before printing anything from the terminal.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test, type BrowserContext, type Page } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { reachOwnDeviceStep, skipOwnDeviceStep } from "../test/helpers/owner-setup";
import { personName, startRealServer, type RealServer } from "./server";

/** The second computer's name: the namespace runner sets this kernel host name, and `up` reports it. */
const DEVICE = "up-e2e-node";

/** The add-device-over-SSH surface the server served (#1140), as one prefix: every path under it is removed. */
const BOOTSTRAP = "/v1/bootstrap";
/** The server's password-relay calls of the system-service upgrade (#1141), as one prefix. */
const PRIVILEGE = "/remote/hosts/privilege";
/** The upgrade's passkey approval calls (#1141). */
const PROMOTE = ["/auth/host-promote-start", "/auth/host-promote-finish", "/auth/host-promote-status"] as const;

/**
 * Every removed route by name: what the deleted web clients called and the deleted server routes served. The matcher
 * below covers more than this (a whole prefix); the list is here so the spec checks that the matcher catches each one.
 */
const NAMED_REMOVED = [
  `${BOOTSTRAP}/ssh-key`, `${BOOTSTRAP}/ws`, `${BOOTSTRAP}/setup/ws`, `${BOOTSTRAP}/direct/ws`, `${BOOTSTRAP}/discovery`,
  `${PRIVILEGE}/probe`, `${PRIVILEGE}/begin`, `${PRIVILEGE}/finish`, `${PRIVILEGE}/cancel`, `${PRIVILEGE}/status`,
  ...PROMOTE,
] as const;

/** Paths that look close to a removed route but are not one, so the matcher cannot pass by matching everything. */
const NEAR_MISSES = [`${BOOTSTRAP}x`, "/auth/device-approve-start", "/remote/hosts", "/remote/ca/status", "/v1/ws"] as const;

/** True when `path` (a URL path, no query) is one of the removed routes or under one of the removed prefixes. */
function isRemovedRoute(path: string): boolean {
  return [BOOTSTRAP, PRIVILEGE].some((prefix) => path === prefix || path.startsWith(`${prefix}/`))
    || (PROMOTE as readonly string[]).includes(path);
}

/** The path of a log entry: entries are either `METHOD /path` or a bare `/path`. */
const routeOf = (entry: string): string => entry.slice(entry.indexOf(" ") + 1);

/** The entries of `log` that reached a removed route. */
const removedIn = (log: readonly string[]): string[] => log.filter((entry) => isRemovedRoute(routeOf(entry)));

/** What the in-page probe saw in the current document. Each document starts it again from zero. */
interface Census {
  /** `navigator.credentials.get` plus `.create` calls. */
  passkeys: number;
  /** One `METHOD /path` per `fetch`, in order. */
  fetches: string[];
  /** The path of every WebSocket the page constructed. */
  sockets: string[];
  /** The socket path of every `WebSocket.send`. */
  sends: string[];
}

/** Where the walk keeps its screenshots, outside the checkout. */
const shot = (name: string): string => tracerEvidencePath("removed-entries-census", `${name}.png`);

/** The real server this file starts once and every test shares. */
let server: RealServer;
/** The one browser context, so the probe and the owner's session carry from test to test. */
let context: BrowserContext;
/** The one page: the join is approved and the census walked in the same document. */
let page: Page;
/** The `up` run of the positive control, stopped in `afterAll` if it is still running. */
let cli: ChildProcess | undefined;
/** Playwright's view of every request and WebSocket the page made, as `METHOD /path` or `WS /path`, across documents. */
const network: string[] = [];

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ browser }) => {
  test.setTimeout(180_000);
  if (!process.env.INFRATERNAL_BIN) throw new Error("INFRATERNAL_BIN did not reach the Playwright test process");
  const caBundle = process.env.UP_TEST_CA_BUNDLE;
  if (!caBundle) throw new Error("UP_TEST_CA_BUNDLE is required: run this spec in scripts/verify-up-approval-namespace");
  server = await startRealServer({
    // Serve the browser on loopback and the CLI on the private fixture veth, as the up approval spec does.
    address: "0.0.0.0",
    hostname: "localhost",
    port: 443,
    remoteListen: "127.0.0.1:7443",
    certificate: async (certificate) => {
      await writeFile(caBundle, `\n${certificate}\n`, { flag: "a" });
    },
  });
  context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  await context.addInitScript(installCensus);
  page = await context.newPage();
  page.on("request", (request) => { network.push(`${request.method()} ${new URL(request.url()).pathname}`); });
  page.on("websocket", (socket) => { network.push(`WS ${new URL(socket.url()).pathname}`); });
  await enrolWithDeviceConnections(page, server);
});

test.afterAll(async () => {
  if (cli?.pid && cli.exitCode === null && cli.signalCode === null) {
    try { process.kill(-cli.pid, "SIGTERM"); } catch { /* The command already exited. */ }
    await waitForExit(cli, 5_000).catch(() => undefined);
  }
  await context?.close();
  await server?.dispose();
});

test("the matcher catches every removed route by name and no near miss", () => {
  expect(NAMED_REMOVED.filter((path) => !isRemovedRoute(path))).toEqual([]);
  expect(NEAR_MISSES.filter((path) => isRemovedRoute(path))).toEqual([]);
});

test("an ordinary join moves the probe: one passkey tap, the approval requests, and the device joins", async () => {
  test.setTimeout(240_000);
  const root = process.env.UP_PRIVATE_ROOT;
  const control = process.env.UP_E2E_CONTROL_DIR;
  const clientNet = process.env.UP_E2E_CLIENT_NETNS;
  const sudoCalls = process.env.UP_SUDO_CALLS;
  const helperOutput = process.env.UP_HELPER_OUTPUT;
  if (!root || !control || !clientNet || !sudoCalls || !helperOutput) {
    throw new Error("The namespace proof did not provide its private fixture paths");
  }
  await writeFile(sudoCalls, "");
  await writeFile(helperOutput, "");
  const stdoutFile = join(control, "census-up-stdout");
  await writeFile(stdoutFile, "");

  // `up` shows its join link only on its controlling terminal, so it runs on a pseudo-terminal whose output is
  // `terminal`; stdout (the final JSON) goes to its own file.
  const upCommand = [
    "/usr/bin/nsenter", `--net=${clientNet}`, "--",
    "/usr/bin/unshare", "--pid", "--fork", `--mount-proc=${join(root, "proc")}`,
    "/usr/sbin/chroot", root, "/infraternal", "up", server.origin, "--json",
  ].map(shellQuote).join(" ");
  let terminal = "";
  const running = spawn("/usr/bin/script", [
    "--quiet", "--flush", "--return", "--command", `exec ${upCommand} >${shellQuote(stdoutFile)}`, "/dev/null",
  ], {
    detached: true,
    env: {
      PATH: "/tmp/decoy:/usr/local/bin:/usr/bin:/bin",
      HOME: "/home/up",
      XDG_DATA_HOME: "/home/up/data",
      SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
      COLUMNS: "100",
      LANG: "C.UTF-8",
      TERM: "xterm",
      NO_COLOR: "1",
    },
    // stdin stays an open pipe so the pseudo-terminal never reads end-of-file.
    stdio: ["pipe", "pipe", "pipe"],
  });
  cli = running;
  running.stdout?.on("data", (chunk: Buffer) => { terminal += chunk.toString("utf8"); });
  running.stderr?.on("data", (chunk: Buffer) => { terminal += chunk.toString("utf8"); });

  // The link is `<origin>/#join=<code>&k=<secret>` (contracts/join-link.md §3).
  const linkPattern = /https:\/\/[^\s/]+\/#join=[A-Za-z0-9_-]+&k=[A-Za-z0-9_-]+/;
  const deadline = Date.now() + 60_000;
  let link = terminal.match(linkPattern)?.[0];
  while (link === undefined) {
    if (running.exitCode !== null || running.signalCode !== null) {
      throw new Error(`infraternal up exited before it showed its join link: ${redact(terminal)}`);
    }
    if (Date.now() >= deadline) throw new Error(`infraternal up did not show its join link in time: ${redact(terminal)}`);
    // sleep: the link arrives on the pseudo-terminal with no event to await; look again every 50 ms until the deadline.
    await new Promise((resolve) => setTimeout(resolve, 50));
    link = terminal.match(linkPattern)?.[0];
  }
  expect(new URL(link).origin, "the link names this server's origin").toBe(new URL(server.origin).origin);

  // A new document for the link, as a person opening it does; the page target (and its virtual passkey) stays.
  const networkBefore = network.length;
  await page.goto("about:blank");
  await gotoWithNetworkRetry(page, link);
  await expect(page.locator("#device-approval-title")).toHaveText(`Add ${DEVICE}`, { timeout: 30_000 });
  const beforeTap = await readCensus(page);
  expect(beforeTap.passkeys, "showing the request asks for no passkey").toBe(0);
  await page.locator("#device-approval-approve").click();
  await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible({ timeout: 120_000 });

  // The probe saw the approval: the tap and the approval requests, in the page and on the wire.
  const approval = await readCensus(page);
  expect(approval.passkeys - beforeTap.passkeys).toBeGreaterThanOrEqual(1);
  for (const call of ["POST /auth/device-approve-start", "POST /auth/device-approve-finish", "POST /auth/link-propose", "POST /auth/link-status"]) {
    expect(approval.fetches, `the page's fetch log has ${call}`).toContain(call);
    expect(network.slice(networkBefore), `the request log has ${call}`).toContain(call);
  }
  // An ordinary join reaches no removed route either, from setup to here.
  expect(removedIn([...approval.fetches, ...approval.sockets, ...approval.sends])).toEqual([]);
  expect(removedIn(network)).toEqual([]);

  // The device side: `up` redeemed its invitation and finished.
  const exit = await waitForExit(running, 120_000);
  const stdout = await readFile(stdoutFile, "utf8");
  expect(exit, `up finished: ${redact(stdout)}`).toEqual({ code: 0, signal: null });
  const result = JSON.parse(stdout) as Record<string, unknown>;
  expect(result.command).toBe("up");
  expect(result.state).toBe("ready");
});

test("walking where the removed entries were makes no passkey call and no removed-route request", async () => {
  test.setTimeout(180_000);
  const networkBefore = network.length;
  // One document for the whole walk: every step below changes only the address's fragment, so the in-page counters
  // cover the page load and every step.
  await page.goto("about:blank");
  await gotoWithNetworkRetry(page, `${server.origin}/#/console`);
  const shell = page.locator(".sh-root");
  await expect(shell).toBeVisible({ timeout: 60_000 });

  // The device's place in Console: the server lists the joined device (offline here: the namespace never starts its
  // service), and none of its rows offers the removed upgrade.
  await expect(shell.getByText(DEVICE).first()).toBeVisible({ timeout: 30_000 });
  await expectNoRemovedEntry(page, "Console");
  await page.screenshot({ path: shot("device-page"), animations: "disabled" });

  // The window menu of the Console window, where window-level entries live.
  await shell.locator(".ui-window-pill[aria-haspopup='menu']").first().click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitem", { name: "Close window" })).toBeVisible();
  expect((await menu.getByRole("menuitem").allTextContents()).filter((label) => /add devices|full access/i.test(label))).toEqual([]);
  await page.screenshot({ path: shot("window-menu"), animations: "disabled" });
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);

  // Mesh and the access line: "Access rules" is what a device's access offers now.
  await page.evaluate(() => { location.hash = "#/mesh"; });
  const accessRules = shell.getByRole("button", { name: "Access rules" }).first();
  await expect(accessRules).toBeVisible({ timeout: 30_000 });
  await accessRules.click();
  // sleep: the rules window mounts after the click with no single ready state to await; a late request from it must still fall inside the walk.
  await page.waitForTimeout(700);
  await expectNoRemovedEntry(page, "Mesh access rules");
  await page.screenshot({ path: shot("access-rules"), animations: "disabled" });

  // The other places: Settings access, the old Add devices address (now nothing), and back to Console.
  for (const hash of ["#/settings/access", "#/mesh/add-host", "#/console"]) {
    await page.evaluate((next) => { location.hash = next; }, hash);
    // sleep: a page mounts its body after the route settles; a poll cannot name every page's ready state.
    await page.waitForTimeout(700);
    await expect(shell).toBeVisible();
    await expectNoRemovedEntry(page, hash);
  }

  // The palette found both removed entries by typing. It still finds the device ("Open shell on …"), so it is live.
  for (const query of [DEVICE, "add devices", "full access", "privileged access upgrade"]) {
    await page.keyboard.press("Control+Shift+K");
    await expect(page.locator("#palette")).toBeVisible();
    await page.keyboard.type(query);
    const results = page.locator("#palette-results .result-label");
    if (query === DEVICE) {
      await expect(results.filter({ hasText: `Open shell on ${DEVICE}` }).first()).toBeVisible();
    } else {
      // sleep: an empty result list has nothing to wait for; give the palette's filter one beat to draw.
      await page.waitForTimeout(300);
    }
    const labels = (await results.allTextContents()).map((label) => label.trim());
    expect(labels.filter((label) => /^Add devices$|full access/i.test(label)), `palette for "${query}"`).toEqual([]);
    if (query === "add devices") await page.screenshot({ path: shot("palette-add-devices"), animations: "disabled" });
    await page.keyboard.press("Escape");
    await expect(page.locator("#palette")).toBeHidden();
  }

  // The probe was live in this document: the page's own server socket opened and sent its first frame.
  await expect.poll(async () => (await readCensus(page)).sockets.length, { timeout: 30_000 }).toBeGreaterThan(0);
  await expect.poll(async () => (await readCensus(page)).sends.length, { timeout: 30_000 }).toBeGreaterThan(0);
  const walk = await readCensus(page);
  expect(walk.passkeys, "passkey calls during the walk").toBe(0);
  expect(removedIn([...walk.fetches, ...walk.sockets, ...walk.sends]), "removed routes in the page's own calls").toEqual([]);
  expect(removedIn(network.slice(networkBefore)), "removed routes on the wire").toEqual([]);
  expect(walk.fetches.length + network.slice(networkBefore).length, "the walk made requests at all").toBeGreaterThan(0);
});

/**
 * The probe, run in every document before its scripts. It wraps the browser's own functions and calls through, so the
 * virtual authenticator, the server and the sockets still answer. Self-contained: Playwright sends it as source text.
 */
function installCensus(): void {
  const census = { passkeys: 0, fetches: [] as string[], sockets: [] as string[], sends: [] as string[] };
  Object.defineProperty(window, "__census", { value: census });
  const pathOf = (url: string): string => {
    try { return new URL(url, location.href).pathname; } catch { return url; }
  };
  for (const method of ["get", "create"] as const) {
    const original = navigator.credentials[method].bind(navigator.credentials) as (options?: unknown) => Promise<unknown>;
    Object.defineProperty(navigator.credentials, method, {
      configurable: true,
      value: (options?: unknown) => { census.passkeys += 1; return original(options); },
    });
  }
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = input instanceof Request ? input : undefined;
    const method = (init?.method ?? request?.method ?? "GET").toUpperCase();
    census.fetches.push(`${method} ${pathOf(request ? request.url : String(input))}`);
    return nativeFetch(input, init);
  };
  // A proxy keeps `instanceof WebSocket`, the constants and the prototype of the browser's own constructor.
  const NativeSocket = window.WebSocket;
  window.WebSocket = new Proxy(NativeSocket, {
    construct(target, args: unknown[], newTarget: unknown) {
      census.sockets.push(pathOf(String(args[0])));
      return Reflect.construct(target, args, newTarget as typeof NativeSocket) as object;
    },
  });
  const nativeSend = NativeSocket.prototype.send;
  NativeSocket.prototype.send = function send(this: WebSocket, data: Parameters<WebSocket["send"]>[0]): void {
    census.sends.push(pathOf(this.url));
    nativeSend.call(this, data);
  };
}

/** Reads the probe's counts in the page's current document. */
async function readCensus(target: Page): Promise<Census> {
  return target.evaluate(() => (window as unknown as { __census: Census }).__census);
}

/** Neither removed entry is drawn anywhere in the shell after `step`. */
async function expectNoRemovedEntry(target: Page, step: string): Promise<void> {
  const shell = target.locator(".sh-root");
  await expect(shell.getByText("Add devices", { exact: true }), `"Add devices" after ${step}`).toHaveCount(0);
  await expect(shell.getByText(/full access/i), `"full access" after ${step}`).toHaveCount(0);
}

/**
 * Signs up the first owner with a virtual PRF passkey and confirms "Set up device connections" on the way, which
 * `up` needs before it can ask to join; skips the last step ("Add your server's computer"), then waits for the shell and
 * for the server to report its device connections ready.
 */
async function enrolWithDeviceConnections(target: Page, real: RealServer): Promise<void> {
  const cdp = await target.context().newCDPSession(target);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  await gotoWithNetworkRetry(target, `${real.origin}/`);
  await target.locator("#setup-token").fill(real.token);
  await target.getByRole("button", { name: "Continue", exact: true }).click();
  await target.locator("#setup-username").fill(personName("census_owner"));
  await target.locator("#setup-display-name").fill("Census owner");
  await target.getByRole("button", { name: "Continue", exact: true }).click();
  await target.getByRole("button", { name: "Create passkey" }).click();
  await expect(target.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await target.locator(".auth-check").click();
  await reachOwnDeviceStep(target);
  await skipOwnDeviceStep(target);
  await expect(target.locator(".sh-root")).toBeVisible({ timeout: 60_000 });
  await expect.poll(async () => target.evaluate(async () => {
    const response = await fetch("/remote/ca/status", {
      method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: "{}",
    });
    const body = await response.json().catch(() => null) as { initialized?: unknown; locked?: unknown } | null;
    return response.status === 200 && body?.initialized === true && body.locked === false;
  }), { timeout: 30_000, message: "device connections are set up and unlocked" }).toBe(true);
}

/**
 * The namespace's `ip rule` edits reach Chromium as network changes, so a navigation can fail with
 * ERR_NETWORK_CHANGED or be cut short by an earlier attempt's error page; it is tried up to three times.
 */
async function gotoWithNetworkRetry(target: Page, url: string): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await target.goto(url);
      return;
    } catch (error) {
      const transient = error instanceof Error
        && (error.message.includes("net::ERR_NETWORK_CHANGED") || error.message.includes("chrome-error://chromewebdata/"));
      if (!transient || attempt === 3) throw error;
      // sleep: the network change has no event the page exposes; give it a moment before the next try.
      await target.waitForTimeout(250);
    }
  }
}

/**
 * Terminal or stdout text that is safe to print: the join link (with its secret) and the QR code lines (which encode
 * it) are removed, and only the last 600 characters are kept.
 */
function redact(text: string): string {
  return text
    .replace(/https?:\/\/\S*#join=\S*/g, "<join link removed>")
    .split(/\r?\n/)
    .filter((line) => !/[█▀▄]/.test(line))
    .join("\n")
    .slice(-600);
}

/** Quotes one word for a POSIX shell. */
function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** Waits for `child` to exit, up to `timeoutMs`, and returns its exit code and signal. */
async function waitForExit(child: ChildProcess, timeoutMs: number): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (child.exitCode !== null || child.signalCode !== null) return { code: child.exitCode, signal: child.signalCode };
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      once(child, "exit").then(([code, signal]) => ({ code: code as number | null, signal: signal as NodeJS.Signals | null })),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("infraternal up did not finish in time")), timeoutMs); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
