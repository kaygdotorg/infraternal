/** Exercises `infraternal up` through a real server and the production approval page (#263, J82's page). */
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { access, mkdir, readFile, readlink, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test, type BrowserContext, type Page } from "playwright/test";
import { startRealServer, type RealServer } from "./server";
import { openInfraternalAfterSetup } from "../test/helpers/owner-setup";

const MACHINE = "up-e2e-node";
/**
 * The join link `up` writes to its terminal: `<origin>/#join=<code>&k=<secret>` (contracts/join-link.md §3), with the
 * 16-character user code and the 43-character join secret captured. The link is a secret: it is never logged.
 */
const JOIN_LINK = /(https:\/\/[^\s/]+)\/#join=([A-Za-z0-9_-]{16})&k=([A-Za-z0-9_-]{43})/;
/** The last line `up` writes after the link and its QR code, so the whole QR has arrived once it is seen. */
const LINK_END = "Don't paste this link anywhere but your own device.";
const SERVICE_BINARY = "/var/lib/infraternal/bin/infraternal";

let server: RealServer;
let context: BrowserContext;
let page: Page;
let cli: ChildProcess | undefined;

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ browser }) => {
  test.setTimeout(180_000);
  if (!process.env.INFRATERNAL_BIN) {
    throw new Error("INFRATERNAL_BIN did not reach the Playwright test process");
  }
  expect(process.env.INFRATERNAL_BIN).toBe(
    join(process.env.CARGO_TARGET_DIR ?? "", "debug/infraternal"),
  );
  const caBundle = process.env.UP_TEST_CA_BUNDLE;
  if (!caBundle) throw new Error("UP_TEST_CA_BUNDLE is required by the namespace proof");
  server = await startRealServer({
    // Serve the browser on loopback and the CLI on the private fixture veth.
    address: "0.0.0.0",
    hostname: "localhost",
    port: 443,
    remoteListen: "127.0.0.1:7443",
    certificate: async (certificate) => {
      await writeFile(caBundle, `\n${certificate}\n`, { flag: "a" });
    },
  });
  context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  page = await context.newPage();
  await enrolOwner(page);
  await provisionRemoteAuthority(page);
});

test.afterAll(async () => {
  if (cli?.pid && cli.exitCode === null && cli.signalCode === null) {
    try { process.kill(-cli.pid, "SIGTERM"); } catch { /* The command already exited. */ }
    await waitForExit(cli, 5_000).catch(() => undefined);
  }
  await context?.close();
  await server?.dispose();
});

test("up is approved in the real page and enrolls over HTTPS without port 7443", async () => {
  test.setTimeout(180_000);
  const control = process.env.UP_E2E_CONTROL_DIR;
  const sudoCalls = process.env.UP_SUDO_CALLS;
  const systemctlCalls = process.env.UP_SYSTEMCTL_CALLS;
  const serviceSystemctlCalls = process.env.UP_SERVICE_SYSTEMCTL_CALLS;
  const helperOutput = process.env.UP_HELPER_OUTPUT;
  const decoyCalls = process.env.UP_DECOY_CALLS;
  const root = process.env.UP_PRIVATE_ROOT;
  const caBundle = process.env.UP_TEST_CA_BUNDLE;
  const clientNet = process.env.UP_E2E_CLIENT_NETNS;
  const evidence = process.env.INFRATERAL_UP_EVIDENCE_DIR;
  if (!control || !sudoCalls || !systemctlCalls || !serviceSystemctlCalls || !helperOutput || !decoyCalls || !root
    || !caBundle || !clientNet) {
    throw new Error("The namespace proof did not provide its private fixture paths");
  }
  const requestLines: string[] = [];
  /** Every request the page made, as `METHOD path?query`, with its body, to prove the join secret never left it. */
  const sentRequests: { line: string; body: string }[] = [];
  const responseLines: string[] = [];
  const failedRequests: string[] = [];
  let inspectedResponse: import("playwright/test").Response | undefined;
  // `up` runs in the private root (paths below are as it sees them); /infraternal is server.binary.
  const dataHome = join(root, "home/up/data");
  const userData = join(dataHome, "infraternal/agent");
  const userIdentity = join(userData, "identity.json");
  const userIdentityFixture = '{"fixture":"existing per-user identity"}\n';
  await mkdir(userData, { recursive: true, mode: 0o700 });
  await writeFile(userIdentity, userIdentityFixture, { mode: 0o600 });
  await writeFile(sudoCalls, "");
  await writeFile(helperOutput, "");

  // `up` shows its join link only on its controlling terminal (#263, join-link §4): run it on a pseudo-terminal whose
  // output is `output.terminal`, with stdout (the final JSON) redirected to its own file.
  const stdoutFile = join(control, "up-stdout");
  await writeFile(stdoutFile, "");
  const upCommand = [
    "/usr/bin/nsenter", `--net=${clientNet}`, "--",
    "/usr/bin/unshare", "--pid", "--fork", `--mount-proc=${join(root, "proc")}`,
    "/usr/sbin/chroot", root, "/infraternal", "up", server.origin, "--json",
  ].map(shellQuote).join(" ");
  const stdout = async (): Promise<string> => readFile(stdoutFile, "utf8");
  const startUp = () => spawn("/usr/bin/script", [
    "--quiet", "--flush", "--return", "--command", `exec ${upCommand} >${shellQuote(stdoutFile)}`, "/dev/null",
  ], {
    detached: true,
    env: {
      // Decoy sudo and systemctl come first: `up` must use the root-owned ones in /usr/bin.
      PATH: "/tmp/decoy:/usr/local/bin:/usr/bin:/bin",
      // No HOSTNAME: shells do not export it, so the name must come from the
      // namespace's kernel host name (`hostname up-e2e-node`, J134 P2-3).
      HOME: "/home/up",
      XDG_DATA_HOME: "/home/up/data",
      SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
      // The compact QR needs a Unicode terminal with room to display it.
      COLUMNS: "100",
      LANG: "C.UTF-8",
      TERM: "xterm",
      NO_COLOR: "1",
    },
    // stdin stays an open pipe so the pseudo-terminal never reads end-of-file.
    stdio: ["pipe", "pipe", "pipe"],
  });
  // Only this isolated client namespace gets a stand-in host mesh. A conflict must
  // stop the real CLI before it requests an approval, then removing it permits retry.
  const clientIp = (...args: string[]) => execFileSync(
    "/usr/bin/nsenter", [`--net=${clientNet}`, "--", "ip", ...args],
  );
  clientIp("link", "add", "infraternal0", "type", "veth", "peer", "name", "up-mesh-peer");
  try {
    cli = startUp();
    const closed = once(cli, "close");
    let refused = "";
    cli.stdout?.on("data", (chunk: Buffer) => { refused += chunk.toString("utf8"); });
    cli.stderr?.on("data", (chunk: Buffer) => { refused += chunk.toString("utf8"); });
    expect(await waitForExit(cli, 10_000)).toEqual({ code: 3, signal: null });
    await closed;
    expect(refused.includes("The host mesh interface is already present")).toBe(true);
    expect(refused.includes("#join="), "a refused up shows no join link").toBe(false);
    expect((await readFile(sudoCalls, "utf8")).length).toBe(0);
    console.log("existing_client_mesh=refused_before_approval");
  } finally {
    clientIp("link", "del", "infraternal0");
  }
  const output = { terminal: "" };
  cli = startUp();
  cli.stdout?.on("data", (chunk: Buffer) => { output.terminal += chunk.toString("utf8"); });
  cli.stderr?.on("data", (chunk: Buffer) => { output.terminal += chunk.toString("utf8"); });

  // Wait for the closing line `up` writes after the link and its QR (up_link.rs `show_on_terminal`), so the QR,
  // whose bytes can arrive in a later pseudo-terminal chunk than the link, is all there.
  await waitFor(() => output.terminal.includes(LINK_END), 45_000);
  expect((await stdout()).length, "up --json must keep pending progress off stdout").toBe(0);
  const [link, linkOrigin, code, secret] = output.terminal.match(JOIN_LINK) ?? [];
  if (link === undefined || linkOrigin === undefined || code === undefined || secret === undefined) {
    throw new Error("the terminal shows no join link of the contract's shape");
  }
  expect(linkOrigin).toBe(new URL(server.origin).origin);
  expect(/[█▀▄]{3,}/.test(output.terminal), "the terminal approval output must include a QR").toBe(true);
  expect(!/poll_token|"token"\s*:/i.test(output.terminal)).toBe(true);

  // Force a new document before following the printed link: a fragment-only navigation does not rerun the page's startup.
  // Keep the same page target so its virtual passkey authenticator remains available for fresh approval.
  // Check the fragment synchronously at fetch. The browser's request and history events can reach Playwright out of order.
  await page.addInitScript(() => {
    const hashes: boolean[] = [];
    Object.defineProperty(window, "upAuthHashPresent", { value: hashes });
    const fetch = window.fetch.bind(window);
    window.fetch = (input, init) => {
      const url = new URL(input instanceof Request ? input.url : input, location.href);
      if (url.pathname.startsWith("/auth/")) hashes.push(location.hash.length > 0);
      return fetch(input, init);
    };
  });
  page.on("request", (request) => {
    const url = new URL(request.url());
    sentRequests.push({ line: `${request.method()} ${url.pathname}${url.search}`, body: request.postData() ?? "" });
    if (url.pathname.startsWith("/auth/")) {
      requestLines.push(url.pathname);
    }
  });
  page.on("response", (response) => {
    const url = new URL(response.url());
    if (url.pathname.startsWith("/auth/") || url.pathname.startsWith("/v1/")) {
      responseLines.push(`${url.pathname} ${response.status()}`);
    }
    if (url.pathname === "/auth/device-inspect") inspectedResponse = response;
  });
  page.on("requestfailed", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/auth/") || url.pathname.startsWith("/v1/")) {
      failedRequests.push(`${url.pathname} ${request.failure()?.errorText ?? "unknown failure"}`);
    }
  });
  await page.goto("about:blank");
  await gotoWithNetworkRetry(page, link);
  try {
    await expect.poll(() => inspectedResponse, { timeout: 15_000 }).toBeDefined();
  } catch (error) {
    const diagnostic = {
      origin: new URL(page.url()).origin,
      hashPresent: await page.evaluate(() => location.hash.length > 0),
      headings: await page.locator("h1, h2").allTextContents(),
      statuses: await page.locator('[role="status"], [role="alert"]').allTextContents(),
      requests: requestLines,
      responses: responseLines,
      failedRequests,
    };
    console.log(`JOIN_APPROVAL_DIAGNOSTIC ${JSON.stringify(diagnostic)}`);
    throw error;
  }
  const inspected = inspectedResponse!;
  expect(inspected.status()).toBe(200);
  const inspection = await inspected.json() as Record<string, unknown>;
  try {
    // The link screen names the device only after the page checked the link's secret against its offer.
    await expect(page.locator("#device-approval-title")).toHaveText(`Add ${MACHINE}`, { timeout: 30_000 });
  } catch (error) {
    const headings = await page.locator("h1, h2").allTextContents();
    const statuses = await page.locator('[role="status"], [role="alert"]').allTextContents();
    const diagnostic = {
      origin: new URL(page.url()).origin,
      hashPresent: await page.evaluate(() => location.hash.length > 0),
      headings,
      statuses,
      requests: requestLines,
      responses: responseLines,
    };
    console.log(`JOIN_APPROVAL_DIAGNOSTIC ${JSON.stringify(diagnostic)}`);
    throw error;
  }
  await expect(page.getByText("System service", { exact: true })).toBeVisible();
  // The review now carries the link's start fields (and whether the viewer owns the server) beside the device's facts.
  expect(Object.keys(inspection).sort()).toEqual(["hostname", "key_fingerprint", "kind", "link", "mode", "owner"]);
  expect(inspection.kind).toBe("join_machine");
  expect(inspection.hostname).toBe(MACHINE);
  expect(inspection.mode).toBe("system");
  expect(inspection.key_fingerprint).toEqual(expect.stringMatching(/^SHA256:[A-Za-z0-9+/]{43}$/));
  await expect(page.locator("#device-approval-approve")).toBeEnabled();
  expect(await page.evaluate(() => location.hash)).toBe("");
  expect(requestLines.length).toBeGreaterThan(0);
  expect(sentRequests.every(({ line }) => !line.includes(code)), "the user code is in no request address").toBe(true);
  expectSecretNeverSent(sentRequests, secret);
  const hashes = await page.evaluate(() => Reflect.get(window, "upAuthHashPresent") as boolean[]);
  expect(hashes.length).toBeGreaterThan(0);
  expect(hashes).not.toContain(true);

  if (evidence) {
    await mkdir(evidence, { recursive: true });
    // The link screen shows no code or secret, so nothing on it needs a mask.
    await page.screenshot({ path: join(evidence, "up-join-approval.png"), animations: "disabled" });
  }

  await page.locator("#device-approval-approve").click();
  try {
    await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible({ timeout: 120_000 });
  } catch (error) {
    const diagnostic = {
      headings: await page.locator("h1, h2").allTextContents(),
      statuses: await page.locator('[role="status"], [role="alert"]').allTextContents(),
      requests: requestLines,
      responses: responseLines,
      failedRequests,
    };
    console.log(`JOIN_APPROVAL_PASSKEY_DIAGNOSTIC ${JSON.stringify(diagnostic)}`);
    throw error;
  }
  // The approval went out through the link-mode requests, and the secret stayed in the page through all of them.
  for (const call of ["/auth/device-approve-start", "/auth/device-approve-finish", "/auth/link-propose", "/auth/link-status"]) {
    expect(requestLines, `the page called ${call}`).toContain(call);
  }
  expectSecretNeverSent(sentRequests, secret);
  const result = await waitForExit(cli, 90_000);
  const finalStdout = await stdout();
  const jsonResult = JSON.parse(finalStdout) as Record<string, unknown>;
  if (result.code !== 0) {
    const helper = await readFile(helperOutput, "utf8").catch(() => "");
    const sudo = await readFile(sudoCalls, "utf8").catch(() => "");
    const systemctl = await readFile(serviceSystemctlCalls, "utf8").catch(() => "");
    const serverSystemctl = await readFile(systemctlCalls, "utf8").catch(() => "");
    const helperStages = helper
      .split(/\r?\n/)
      .filter((line) => /^(UP_STAGE=enrollment|UP_RESULT=[0-9]+)$/.test(line));
    const diagnostic = {
      exitCode: result.code,
      state: jsonResult.state,
      errorCode: jsonResult.error_code,
      message: jsonResult.message,
      helperStages,
      sudoCalls: sudo.trim().split(/\r?\n/).filter(Boolean).length,
      systemctlCalls: systemctl.trim().split(/\r?\n/).filter(Boolean),
      serverSystemctlCalls: serverSystemctl.trim().split(/\r?\n/).filter(Boolean),
    };
    throw new Error(`up failed after approval: ${JSON.stringify(diagnostic)}`);
  }
  expect(jsonResult.command === "up" && jsonResult.state === "ready").toBe(true);
  expect(finalStdout.trim().split(/\r?\n/).length).toBe(1);
  expect(!finalStdout.includes(code)).toBe(true);
  expect(!finalStdout.includes(secret)).toBe(true);
  expect(!finalStdout.includes("#join=")).toBe(true);
  // The device the owner approved is the one that installed: its key is the one the review showed.
  expect((jsonResult.data as Record<string, unknown>).key_fingerprint).toBe(inspection.key_fingerprint);
  expect(!/user_code|poll_token|approval_(url|qr)|"token"\s*:/i.test(finalStdout)).toBe(true);
  expect(finalStdout.includes("/usr/local/bin/infraternal")).toBe(true);
  expect(finalStdout.includes("active")).toBe(true);

  expect(await readFile(decoyCalls, "utf8"), "a PATH decoy ran instead of the trusted program").toBe("");
  expect(await readFile(sudoCalls, "utf8")).toBe("sudo\n");
  // A system `up` installs the host firewall unit first (#483), then the agent service. The read-only `list-units`
  // and `list-unit-files` probes that look for foreign units are not part of the order, so they are left out.
  const changingCalls = (await readFile(serviceSystemctlCalls, "utf8"))
    .split("\n")
    .filter((line) => line !== "" && !line.startsWith("list-unit"));
  expect(changingCalls).toEqual([
    "daemon-reload",
    "enable infraternal-firewall.service",
    "restart infraternal-firewall.service",
    "enable --now infraternal-agent.service",
    "is-active infraternal-agent.service",
  ]);
  expect(await readlink("/usr/local/bin/infraternal")).toBe(SERVICE_BINARY);
  expect((await stat(SERVICE_BINARY)).size).toBe((await stat(server.binary)).size);
  const unit = await readFile("/etc/systemd/system/infraternal-agent.service", "utf8");
  expect(unit).toContain(`ExecStart=${SERVICE_BINARY} agent run --data /var/lib/infraternal/agent`);
  await access("/var/lib/infraternal/agent/identity.json");
  expect(await readFile(userIdentity, "utf8")).toBe(userIdentityFixture);
  await expect(access(join(userData, "join-key.pk8"))).rejects.toThrow();
});

/** Enrols the first owner on the real setup card with a virtual passkey, then waits for the app's remote terminal. */
async function enrolOwner(target: Page): Promise<void> {
  const cdp = await target.context().newCDPSession(target);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2",
    ctap2Version: "ctap2_1",
    transport: "internal",
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
    hasPrf: true,
  } });
  await gotoWithNetworkRetry(target, `${server.origin}/`);
  await target.locator("#setup-token").fill(server.token);
  await target.getByRole("button", { name: "Continue", exact: true }).click();
  await target.locator("#setup-username").fill("up_e2e_owner");
  await target.locator("#setup-display-name").fill("Up e2e owner");
  await target.getByRole("button", { name: "Continue", exact: true }).click();
  await target.getByRole("button", { name: "Create passkey" }).click();
  await expect(target.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await target.locator(".auth-check").click();
  await openInfraternalAfterSetup(target);
  await expect(target.getByRole("application", { name: "Remote terminal" })).toBeVisible({ timeout: 15_000 });
}

/**
 * The namespace's `ip rule` edits reach Chromium as network changes. A navigation can then fail with
 * ERR_NETWORK_CHANGED, or, when run as real root, be cut short by the error page of an earlier attempt committing late.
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
      await target.waitForTimeout(250);
    }
  }
}

/**
 * Brings the freshly set-up server's host-connection authority (its CA) from locked to ready by driving the real
 * passkey ceremony from the command palette, then waits until the server reports it initialized and unlocked.
 * `up` needs that authority before it can enrol a machine. On failure it throws with the request log that led there.
 */
async function provisionRemoteAuthority(target: Page): Promise<void> {
  const requests: string[] = [];
  const responses: string[] = [];
  const failedRequests: string[] = [];
  const onRequest = (request: import("playwright/test").Request): void => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/remote/ca/") || url.pathname === "/auth/session" || url.pathname === "/auth/wraps") {
      requests.push(`${request.method()} ${url.pathname}`);
    }
  };
  const onResponse = (response: import("playwright/test").Response): void => {
    const url = new URL(response.url());
    if (url.pathname.startsWith("/remote/ca/") || url.pathname === "/auth/session" || url.pathname === "/auth/wraps") {
      responses.push(`${url.pathname} ${response.status()}`);
    }
  };
  const onRequestFailed = (request: import("playwright/test").Request): void => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/remote/ca/") || url.pathname === "/auth/session" || url.pathname === "/auth/wraps") {
      failedRequests.push(`${url.pathname} ${request.failure()?.errorText ?? "unknown failure"}`);
    }
  };
  target.on("request", onRequest);
  target.on("response", onResponse);
  target.on("requestfailed", onRequestFailed);
  // A brand-new account has no devices, so the server-restart toast and inbox card are not shown (#512). The command
  // palette always offers "Set up device connections" (or "Unlock" after a restart), which runs the same real passkey
  // ceremony.
  const unlockDeviceConnections = async (): Promise<void> => {
    const row = target.locator("#palette-results .result-label").filter({ hasText: /^(Set up|Unlock) device connections$/ });
    // The page learns the lock state from a status call that runs after the first paint (and again when the page
    // returns to view, at most every 5 s). A palette opened before that answer lists no row, so close it, let the
    // page ask again, and reopen until the row is there.
    for (let attempt = 1; ; attempt += 1) {
      await target.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await target.keyboard.press("Control+Shift+K");
      await expect(target.locator("#palette")).toBeVisible();
      await target.keyboard.type("device connections");
      if (await row.isVisible() || await row.waitFor({ timeout: 3_000 }).then(() => true, () => false)) break;
      if (attempt === 6) throw new Error("the palette never offered device connections");
      await target.keyboard.press("Escape");
      // sleep: the page asks the server for the lock state at most every 5 s, so a faster retry only repeats the question
      await target.waitForTimeout(2_000);
    }
    await row.click();
  };
  try {
    await target.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    const readStatus = async (): Promise<{ status: number; body: unknown }> => target.evaluate(async () => {
      const response = await fetch("/remote/ca/status", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      return { status: response.status, body: await response.json().catch(() => null) };
    });
    const before = await readStatus();
    // The status answer carries more fields over time (availability, clock, roots); only these two decide the step.
    expect(before.status).toBe(200);
    expect(before.body).toMatchObject({ initialized: false, locked: true });
    await unlockDeviceConnections();
    const messages = new Set<string>();
    let after = before;
    let ready = false;
    for (let attempt = 0; attempt < 30; attempt += 1) {
      for (const message of await target.locator('[role="status"], [role="alert"]').allTextContents()) {
        if (message.trim()) messages.add(message.trim());
      }
      after = await readStatus();
      if (after.status === 200 && typeof after.body === "object" && after.body !== null
        && "initialized" in after.body && after.body.initialized === true
        && "locked" in after.body && after.body.locked === false) {
        ready = true;
        break;
      }
      await target.waitForTimeout(1_000);
    }
    if (!ready) {
      throw new Error(`remote CA setup failed: ${JSON.stringify({ before, after, messages: [...messages], requests, responses, failedRequests })}`);
    }
  } finally {
    target.off("request", onRequest);
    target.off("response", onResponse);
    target.off("requestfailed", onRequestFailed);
  }
}

/**
 * Fails when the join secret `k` reached the server: in any request address (path or query) or any request body the
 * page sent. The secret proves the approver to the device and must stay in the page (join-link §1). The failure
 * message names only the request, never the secret.
 */
function expectSecretNeverSent(requests: readonly { line: string; body: string }[], secret: string): void {
  expect(requests.length, "the page made requests to check").toBeGreaterThan(0);
  const leaked = requests.filter(({ line, body }) => line.includes(secret) || body.includes(secret)).map(({ line }) => line);
  expect(leaked, "requests that carried the join secret").toEqual([]);
}

/** Quotes one word for a POSIX shell. */
function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

async function waitFor(predicate: () => boolean, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (cli?.exitCode !== null || cli?.signalCode !== null) {
      throw new Error("infraternal up exited before printing its join code");
    }
    if (Date.now() >= deadline) throw new Error("infraternal up did not print its join code in time");
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

async function waitForExit(child: ChildProcess, timeoutMs: number): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return { code: child.exitCode, signal: child.signalCode };
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      once(child, "exit").then(([code, signal]) => ({ code: code as number | null, signal: signal as NodeJS.Signals | null })),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("infraternal up did not finish after approval")), timeoutMs); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
