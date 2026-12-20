// SPDX-License-Identifier: AGPL-3.0-only
/** Drives enrolled test fixtures through the owner-facing browser and CLI entry points. */
import type { Page } from "../../apps/tracer/node_modules/playwright";
import { origin, palette, until } from "./browser";
import type { shellJourney, signIn, skip, step } from "./run";

/** One leased, disposable machine. The driver owns fixture isolation and executes the real CLI. */
interface HostFixture {
  name: string;
  driver: string;
}

/** Operator-supplied fixture addresses and executable adapters, selected only for a full run. */
interface Fixture {
  linux?: HostFixture;
  mac?: HostFixture;
  warmUpdate?: string;
}

/** Shared recording and browser functions provided by the runner. */
interface Harness {
  signIn: typeof signIn;
  shellJourney: typeof shellJourney;
  step: typeof step;
  skip: typeof skip;
  screenshot(page: Page, file: string): Promise<void>;
}

/**
 * The host key `infraternal up` prints next to its join code. The CLI writes it as a
 * column ("Host key  ABCD EFGH IJKL MNOP", crates/infraternal/src/cli/output.rs
 * render_approval); a color terminal puts the label in the label tone, so one SGR escape
 * may follow the label. Builds before #833 printed "Machine key  ..." or "Machine key: ...".
 * All are accepted so the journey follows the shipped wording.
 */
export const JOIN_MACHINE_KEY =
  /(?:Host|Machine) key(?:\x1b\[[0-9;]*m)?:?\s+([A-Za-z0-9+/]{4}(?: [A-Za-z0-9+/]{4}){3})/;

/**
 * A finished `infraternal up`: "<name> joined the server." (system service, up.rs), the
 * macOS user-mode sentence, or the older "Machine joined as" / "Service: active" lines.
 */
export const JOIN_READY = /Machine joined as|Service: active|joined the server/;

/** Bound CLI output in memory, since the PTY may carry a join code and its QR. */
function start(program: string, ...args: string[]) {
  if (!program.startsWith("/")) throw new Error("Fixture drivers must be absolute executable paths");
  let output = "";
  const child = Bun.spawn([program, ...args], { stdout: "pipe", stderr: "pipe", stdin: "ignore" });
  /** Collect one pipe without logging it or accumulating unbounded output. */
  async function collect(stream: ReadableStream<Uint8Array>) {
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      output = (output + decoder.decode(value, { stream: true })).slice(-24_000);
    }
  }
  const finished = Promise.all([child.exited, collect(child.stdout), collect(child.stderr)]).then(([exit]) => exit);
  const timeout = setTimeout(() => child.kill("SIGKILL"), 240_000);
  void finished.finally(() => clearTimeout(timeout));
  return { child, finished, get output() { return output; } };
}

/** Runs an adapter operation and returns its sanitized user-facing text to the journal. */
async function cli(executable: string, operation: string, ...args: string[]) {
  const run = start(executable, operation, ...args);
  const exit = await run.finished;
  const message = run.output.trim();
  if (exit !== 0) throw new Error(`${operation} exited ${exit}: ${message.split("\n").at(-1) || "no message"}`);
  return message || `${operation} exited 0`;
}

/** Follows the PTY's approval link only on the test origin and compares the displayed code and machine key. */
export async function joinHost(page: Page, host: HostFixture, platform: "linux" | "mac", shot: () => Promise<void>) {
  const run = start(host.driver, "up", origin);
  try {
    const approval = await until(() => {
      const code = run.output.match(/#join=([A-Za-z0-9_-]{16})\b/)?.[1];
      const key = run.output.match(JOIN_MACHINE_KEY)?.[1];
      if (code && key) return { code, key };
      if (run.child.exitCode !== null) throw new Error(`up exited ${run.child.exitCode}: ${run.output.trim().split("\n").at(-1)}`);
    }, "infraternal up never printed the approval URL and machine key", 55_000);
    await page.goto("about:blank");
    try {
      await page.goto(`${origin}/#join=${approval.code}`);
    } catch {
      throw new Error("Could not open the test server's machine approval page");
    }
    const title = page.getByRole("heading", { name: new RegExp(`^Add ${host.name.replaceAll(".", "\\.")} to `) });
    await title.waitFor();
    const mode = platform === "mac" ? "User service" : "System service";
    await page.getByText(mode, { exact: true }).waitFor();
    if ((await page.locator("#device-approval-code").innerText()).trim() !== approval.code ||
        !await page.getByText(approval.key, { exact: true }).isVisible()) throw new Error("The browser code or machine key differed from the CLI");
    await shot();
    await page.locator("label.auth-check").click();
    await page.getByRole("button", { name: "Approve with passkey", exact: true }).click();
    await page.getByRole("heading", { name: "Machine approved", exact: true }).waitFor();
    const exit = await run.finished;
    if (exit !== 0) throw new Error(`up exited ${exit}: ${run.output.trim().split("\n").at(-1)}`);
    if (!JOIN_READY.test(run.output)) throw new Error("up exited without a ready installation message");
    await page.goto(origin);
    return `Machine approved, ${mode}. ${run.output.split("\n").filter((line) => JOIN_READY.test(line)).join(" ")}`;
  } finally {
    if (run.child.exitCode === null) run.child.kill("SIGTERM");
    await run.finished;
  }
}

/** Runs the confirmation on a specific hostname and waits for the server's response. */
export async function hostAction(page: Page, name: string, verb: "Remove" | "Forget", cancel = false) {
  const label = verb === "Remove" ? `Remove host: ${name}` : `Forget ${name}`;
  const rows = await palette(page, label);
  await rows.filter({ has: page.getByText(label, { exact: true }) }).click();
  const tip = page.locator(".ui-confirm-tip[data-open=true]").filter({ hasText: `${verb} ${name}?` });
  const question = (await tip.innerText()).trim();
  if (cancel) {
    await tip.getByRole("button", { name: "Keep", exact: true }).click();
    return question;
  }
  const route = verb === "Remove" ? "remove/finish" : "forget";
  const reply = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.origin === origin && url.pathname === `/remote/hosts/${route}` && response.request().method() === "POST" && response.status() !== 428;
  }, { timeout: 24_000 }).catch(() => undefined);
  await tip.getByRole("button", { name: verb, exact: true }).click();
  const tap = page.getByRole("button", { name: "Confirm with passkey", exact: true });
  if (await Promise.race([tap.waitFor({ timeout: 24_000 }).then(() => true, () => false), reply.then(() => false)])) await tap.click();
  const response = await reply;
  if (!response) throw new Error(`${verb} did not return a completion response`);
  const body = await response.json().catch(() => ({}));
  if (!response.ok() || (verb === "Forget" ? body.state !== "forgotten" : !["pending", "removed"].includes(body.state))) {
    throw new Error(`${verb} returned ${response.status()}: ${body.message ?? body.state ?? "no status"}`);
  }
  return `${question} • ${body.message ?? body.state}`;
}

/** Checks the fixture's displayed identity before any operation which might change machine state. */
function validate(fixture: HostFixture) {
  if (!/^[a-z0-9][a-z0-9.-]+$/.test(fixture.name) || !fixture.driver?.startsWith("/")) {
    throw new Error("A fixture needs a hostname and an absolute driver");
  }
}

/** Covers one disposable machine, releasing its lease and cleaning its installation on every path. */
async function lifecycle(h: Harness, page: Page, host: HostFixture, platform: "linux" | "mac") {
  const phase = `${platform}-${host.name}`;
  const lease = await h.step(`${phase}-fixture-preflight`, undefined, () => cli(host.driver, "prepare", origin, host.name));
  if (!lease) return h.skip(`${phase}-lifecycle`, "Fixture preflight failed");
  try {
    const unique = await h.step(`${phase}-display-name`, page, async () => {
      const rows = await palette(page, host.name);
      const matching = rows.filter({ has: page.getByText(
        new RegExp(`^(?:Open shell on |Remove host: |Forget )?${host.name.replaceAll(".", "\\.")}$`),
      ) });
      if (await matching.count()) throw new Error("A host with the fixture name is already present");
      await page.keyboard.press("Escape");
      return "The fixture name is available";
    });
    if (!unique) return h.skip(`${phase}-lifecycle`, "Fixture name already present or inventory unavailable");
    const joined = await h.step(`${phase}-up-approve`, page, () => joinHost(page, host, platform, () => h.screenshot(page, `${phase}-approval.png`)));
    if (!joined) return h.skip(`${phase}-joined-host-checks`, "Fresh up or passkey approval failed");
    await h.step(`${phase}-status`, undefined, async () => {
      const output = await cli(host.driver, "status");
      if (!/infraternal agent is running on this machine/i.test(output)) throw new Error(output);
      return output;
    });
    await h.step(`${phase}-mesh-status`, undefined, async () => {
      const output = await cli(host.driver, "mesh-status");
      if (!/Mesh is on|Mesh system service is running/i.test(output)) throw new Error(output);
      return output;
    });
    await h.shellJourney(page, `${phase}-joined`, host.name);
    const offline = await h.step(`${phase}-offline-for-remove`, undefined, () => cli(host.driver, "offline"));
    if (!offline) return h.skip(`${phase}-remove-forget`, "Could not stop the fixture's service for the offline flow");
    await h.step(`${phase}-remove-cancel`, page, () => hostAction(page, host.name, "Remove", true));
    const removed = await h.step(`${phase}-remove`, page, () => hostAction(page, host.name, "Remove"));
    if (removed) await h.step(`${phase}-forget`, page, () => hostAction(page, host.name, "Forget"));
    else await h.skip(`${phase}-forget`, "Remove did not revoke the fixture host");
    await h.step(`${phase}-uninstall`, undefined, () => cli(host.driver, "uninstall"));
    const clean = await h.step(`${phase}-verify-uninstall`, undefined, () => cli(host.driver, "verify-clean"));
    if (clean) {
      const rejoined = await h.step(`${phase}-rejoin`, page, () => joinHost(page, host, platform, () => h.screenshot(page, `${phase}-rejoin-approval.png`)));
      if (rejoined) {
        await h.shellJourney(page, `${phase}-rejoined`, host.name);
        const removedAgain = await h.step(`${phase}-remove-rejoined`, page, () => hostAction(page, host.name, "Remove"));
        if (removedAgain) await h.step(`${phase}-wait-rejoin-cleanup`, undefined, () => cli(host.driver, "verify-clean"));
      }
    } else await h.skip(`${phase}-rejoin`, "Uninstall left state on the machine");
  } finally {
    await h.step(`${phase}-fixture-release`, undefined, () => cli(host.driver, "release"));
  }
}

/** Runs the warm apply and both disposable machine journeys against the same deployed test instance. */
export async function runFixture(config: Fixture, h: Harness) {
  if (config.linux) validate(config.linux);
  if (config.mac) validate(config.mac);
  if (config.linux && config.mac && config.linux.name === config.mac.name) {
    throw new Error("Linux and Mac fixtures must be distinct");
  }
  if (!config.warmUpdate) await h.skip("warm-update", "No signed test update was staged");
  const desktop = await h.signIn("fixture", 1440, 900);
  if (desktop) {
    try {
      if (config.warmUpdate) {
        // Track the existing app connection once before running the two warm probes.
        await desktop.page.reload();
        await h.shellJourney(desktop.page, "embedded-before-warm");
        const applied = await h.step("warm-update-apply", undefined, async () => {
          const output = await cli(config.warmUpdate!, "apply", origin);
          if (!/server restarted warm/i.test(output)) throw new Error("Update did not report a successful warm restart: " + output);
          return output;
        });
        if (applied) await h.shellJourney(desktop.page, "embedded-after-warm");
        else await h.skip("embedded-after-warm", "No warm update was verified");
      }
      if (config.linux) await lifecycle(h, desktop.page, config.linux, "linux");
      else await h.step("linux-fixture", undefined, async () => {
        throw new Error("No isolated Linux fixture was configured");
      });
      await desktop.page.setViewportSize({ width: 393, height: 852 });
      if (config.mac) await lifecycle(h, desktop.page, config.mac, "mac");
      else await h.step("mac-fixture", undefined, async () => {
        throw new Error("No leased Mac fixture was configured");
      });
    } finally {
      await desktop.close();
    }
  } else await h.skip("fixture-lifecycle", "Passkey sign-in failed");
}
