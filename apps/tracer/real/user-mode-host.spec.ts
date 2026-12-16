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
 *
 * Before the uninstall it starts `infraternal agent move-to-system` from the host's terminal up to the password step:
 * a device sign-in with `hosts:write`, the move's approval link approved with the owner's passkey, and a wrong
 * password typed at the prompt. The move must end with "wrong password" and leave the user service running. Here it
 * never types a real password, and it refuses to start when this account can become root without one.
 *
 * With `USER_MODE_VM` (a JSON file naming the VM's SSH port, keys and the account's password) the spec runs inside a
 * throwaway VM that `scripts/move-to-system-vm/run` boots: the browser, the server and the server's infraternal agent
 * all run in the VM, as a test account, and the host is the VM's `mover` account, reached over the VM's own SSH.
 * After the wrong password the move runs again with the account's real password. Then root inside the VM checks the
 * result: the system service runs as the same host (same host id), and the user service is gone. Nothing of the run,
 * and no root, exists outside the VM.
 */
import { spawn, spawnSync, type ChildProcess, type SpawnSyncReturns } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { enrolOwner } from "./addhost-flow";
import { startRealServer } from "./server";
import { startHost } from "./ssh-host";

/** The spec runs only when asked: it installs a real user service into the account that runs it. */
const enabled = process.env.USER_MODE_HOST_E2E === "1";

/** A deliberately wrong password for the move's prompt; the move must end with nothing changed. Not a secret. */
const WRONG_PASSWORD = "not-the-password-795";

/** The throwaway VM `scripts/move-to-system-vm/run` booted, when the proof goes all the way to root. */
type Vm = { port: number; user: string; key: string; rootKey: string; passwordFile: string };
/** Where the fixture server's certificate goes inside the VM; vm.nix's sshd names this path to every session. */
const VM_ANCHOR = "/etc/infraternal-test-anchor.pem";
/** The VM, or none: then the host is this account on this machine. */
const vm: Vm | undefined = process.env.USER_MODE_VM ? JSON.parse(readFileSync(process.env.USER_MODE_VM, "utf8")) as Vm : undefined;

/** Quote one word for a POSIX shell. */
function quote(word: string): string {
  return `'${word.replaceAll("'", "'\\''")}'`;
}

/**
 * The account whose user service moves: this account on this machine, or `mover` in the VM over SSH. Every host
 * command of the spec goes through it, so the same steps prove both.
 */
class Account {
  /** The account's home on the host. */
  readonly home: string;
  /** What Add host is given: `user@127.0.0.1:port`. */
  target = "";
  /** The fixture server's certificate on the host: this run's copy here, or [`VM_ANCHOR`] in the VM. */
  anchor = "";

  /** The account on this machine, or `mover` in `machine`. */
  constructor(readonly machine: Vm | undefined) {
    this.home = machine ? `/home/${machine.user}` : homedir();
  }

  /** The launcher a user-mode install puts on the account's PATH. */
  get launcher(): string { return join(this.home, ".local/bin/infraternal"); }
  /** The user unit a user-mode install writes. */
  get unitFile(): string { return join(this.home, ".config/systemd/user/infraternal-agent.service"); }

  /** The variables every CLI run gets: the account's PATH and the fixture server's test trust anchor. */
  env(): Record<string, string> {
    return { PATH: `${join(this.home, ".local/bin")}:/run/wrappers/bin:/run/current-system/sw/bin:/usr/bin:/bin`, INFRATERNAL_TEST_TRUST_ANCHOR: this.anchor, NO_COLOR: "1", LANG: "C.UTF-8", COLUMNS: "100" };
  }

  /** The `ssh` words that reach the VM as `user`, with a terminal when `tty`. */
  ssh(user: "mover" | "root", tty: boolean): string[] {
    const machine = this.machine!;
    return ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
      "-p", String(machine.port), "-i", user === "root" ? machine.rootKey : machine.key, ...(tty ? ["-tt"] : ["-T"]), `${user === "root" ? "root" : machine.user}@127.0.0.1`];
  }

  /** Run `argv` as the account and wait; `input` goes to its standard input. */
  run(argv: string[], options: { input?: string; timeout?: number; root?: boolean } = {}): SpawnSyncReturns<string> {
    const timeout = options.timeout ?? 120_000;
    if (!this.machine) {
      if (options.root) throw new Error("root commands run only inside the VM");
      return spawnSync(argv[0]!, argv.slice(1), { encoding: "utf8", timeout, input: options.input, env: { ...process.env, ...this.env() } });
    }
    const variables = Object.entries(this.env()).map(([name, value]) => `${name}=${quote(value)}`).join(" ");
    const [ssh, ...words] = this.ssh(options.root ? "root" : "mover", false);
    return spawnSync(ssh!, [...words, `env ${variables} ${argv.map(quote).join(" ")}`], { encoding: "utf8", timeout, input: options.input });
  }

  /** Start `argv` as the account; on a pseudo-terminal when `tty`, since the move reads its password from one. */
  start(argv: string[], tty: boolean): ChildProcess {
    if (!this.machine) {
      const command = tty ? ["/usr/bin/script", "--quiet", "--flush", "--return", "--command", `exec ${argv.map(quote).join(" ")}`, "/dev/null"] : argv;
      return spawn(command[0]!, command.slice(1), { env: { ...process.env, ...this.env() }, stdio: ["pipe", "pipe", "pipe"] });
    }
    const variables = Object.entries(this.env()).map(([name, value]) => `${name}=${quote(value)}`).join(" ");
    const words = this.ssh("mover", tty);
    return spawn(words[0]!, [...words.slice(1), `env ${variables} ${argv.map(quote).join(" ")}`], { stdio: ["pipe", "pipe", "pipe"] });
  }

  /** Whether `path` exists on the host. */
  exists(path: string, root = false): boolean {
    if (!this.machine) return existsSync(path);
    return this.run(["test", "-e", path], { root }).status === 0;
  }

  /** `systemctl --user` as the account, trimmed standard output whatever its exit status. */
  userctl(...args: string[]): string {
    return (this.run(["systemctl", "--user", ...args], { timeout: 30_000 }).stdout ?? "").trim();
  }

  /** The installed CLI with `--json`, its envelope parsed. */
  cli(...args: string[]): { status: number | null; json: Record<string, unknown> | undefined; text: string } {
    const run = this.run([this.launcher, ...args, "--json"]);
    let json: Record<string, unknown> | undefined;
    try { json = JSON.parse(run.stdout) as Record<string, unknown>; } catch { json = undefined; }
    return { status: run.status, json, text: `${run.stdout}\n${run.stderr}` };
  }
}

/** Collect a child's stdout and stderr as one transcript and resolve with its exit code. */
function watch(child: ChildProcess): { output: () => string; exit: Promise<number | null> } {
  let text = "";
  child.stdout?.on("data", (chunk: Buffer) => { text += chunk.toString("utf8"); });
  child.stderr?.on("data", (chunk: Buffer) => { text += chunk.toString("utf8"); });
  return { output: () => text, exit: new Promise((resolve) => child.on("close", (code) => resolve(code))) };
}

/** Wait until `found` returns a value from the transcript, or fail with the transcript's tail. */
async function waitForText<T>(output: () => string, found: (text: string) => T | undefined, what: string, timeout = 90_000): Promise<T> {
  const end = Date.now() + timeout;
  for (;;) {
    const value = found(output());
    if (value !== undefined) return value;
    if (Date.now() > end) throw new Error(`no ${what}; the terminal shows: ${output().slice(-1500)}`);
    await new Promise((resolve) => setTimeout(resolve, 250)); // sleep: poll the child's transcript
  }
}

/** Sign the host's CLI in to `origin` with `hosts:write`, approved in `page` with the owner's passkey. */
async function signIn(account: Account, page: Page, origin: string): Promise<void> {
  const signing = watch(account.start([account.launcher, "sign-in", origin, "--scope", "hosts:write", "--json"], false));
  const link = await waitForText(signing.output, (text) => /"verification_url"\s*:\s*"([^"]+)"/.exec(text)?.[1], "sign-in approval link");
  await page.goto("about:blank");
  await page.goto(link);
  // The page asks the person to match the code with the terminal's before it lets them approve.
  const userCode = await waitForText(signing.output, (text) => /"user_code"\s*:\s*"([^"]+)"/.exec(text)?.[1], "sign-in code");
  await expect(page.locator("#device-approval-code")).toHaveText(userCode, { timeout: 30_000 });
  await page.getByText("I checked that this code matches the code in my terminal").click();
  await expect(page.locator("#device-approval-code-match")).toBeChecked();
  await page.getByRole("button", { name: "Approve with passkey" }).click({ timeout: 30_000 });
  expect(await signing.exit, signing.output()).toBe(0);
}

/**
 * Run `agent move-to-system` on a pseudo-terminal: approve its link in `page`, then type `password` at its prompt.
 * Returns the exit status and the transcript with the approval links, their QR codes and the codes redacted; `shot`
 * names the screenshots.
 */
async function move(account: Account, page: Page, password: string, evidence: string, shot: string): Promise<{ exit: number | null | "hung"; prompt: string; transcript: string }> {
  const child = account.start([account.launcher, "agent", "move-to-system"], true);
  const moving = watch(child);
  const approval = await waitForText(moving.output, (text) => /https:\/\/\S+#action-approval=[A-Za-z0-9_-]{43}/.exec(text)?.[0], "move approval link");
  await page.goto("about:blank");
  await page.goto(approval);
  await expect(page.locator("#people-command-title")).toContainText("to the system service?", { timeout: 30_000 });
  await page.screenshot({ path: join(evidence, `${shot}-review.png`) });
  await page.locator(".auth-primary").click();
  await expect(page.locator("#people-command-title")).toHaveText("Approved", { timeout: 60_000 });
  await page.screenshot({ path: join(evidence, `${shot}-approved.png`) });
  const prompt = await waitForText(moving.output, (text) => /(Your password for (?:sudo|doas) on this host: |Root password: )/.exec(text)?.[1], "password prompt");
  child.stdin?.write(`${password}\n`);
  const exit = await Promise.race([moving.exit, new Promise<"hung">((resolve) => setTimeout(() => resolve("hung"), 600_000))]);
  // The QR code below the link encodes the same link, so its block-character rows go too.
  const transcript = moving.output().replace(/#action-approval=[A-Za-z0-9_-]{43}/g, "#action-approval=<redacted>").replace(/Code [A-Za-z0-9_-]{8}/g, "Code <redacted>")
    .replace(/^.*[▀▄█].*(\r?\n|$)/gm, "");
  writeFileSync(join(evidence, `${shot}-terminal.txt`), transcript.replaceAll(password, "<password>"));
  expect(transcript.includes(password), "the typed password must never be echoed").toBe(false);
  return { exit, prompt, transcript };
}

/** The host id in a state directory's identity, read on the host (as root for the system service's). */
function hostId(account: Account, state: string, root: boolean): string {
  const read = account.run(["cat", join(state, "identity.json")], { root });
  return String((JSON.parse(read.stdout) as { host_id?: string }).host_id ?? "");
}

test.skip(!enabled, "installs a real user service into this account; set USER_MODE_HOST_E2E=1 on a disposable build account");

test("a user-mode host installs, survives a restart, moves to the system service and uninstalls (#795)", async ({ browser }) => {
  test.setTimeout(1_500_000);
  const account = new Account(vm);
  expect(account.exists(account.unitFile), "this account already has an infraternal user service; refuse to touch it").toBe(false);
  /** The CLI's saved sign-in keys in this account; the run signs in and removes them at the end. */
  const credentials = join(account.home, ".config/infraternal/credentials.json");
  expect(account.exists(credentials), "this account already has a saved CLI sign-in; refuse to replace it").toBe(false);
  const evidence = tracerEvidencePath("user-mode-795");
  mkdirSync(evidence, { recursive: true });
  // The host's infraternal agent verifies the fixture server's self-signed HTTPS certificate through the test trust
  // anchor of a `test-trust-anchor` build, handed to the SSH sessions setup runs in.
  const localAnchor = join(evidence, "server-ca.pem");
  // The VM's sshd hands this fixed path to every session (vm.nix), so setup's own SSH sessions trust the server too.
  account.anchor = vm ? VM_ANCHOR : localAnchor;
  const remotePort = Number(process.env.TRACER_TEST_PORT ?? 4444) + 1000;
  const server = await startRealServer({
    remoteListen: `127.0.0.1:${remotePort}`,
    certificate: async (pem) => { writeFileSync(localAnchor, pem, { mode: 0o600 }); },
  });
  let stopHost = (): void => undefined;
  let privateKey: string;
  if (vm) {
    // The spec itself runs inside the VM, so the server's loopback origin is the VM's own. The anchor at the same
    // path in the VM, for the account's sessions, its user manager and, after the move, the system manager.
    expect(account.run(["sh", "-c", `cat > ${quote(VM_ANCHOR)} && chmod 644 ${quote(VM_ANCHOR)}`], { root: true, input: readFileSync(localAnchor, "utf8") }).status).toBe(0);
    account.run(["systemctl", "set-environment", `INFRATERNAL_TEST_TRUST_ANCHOR=${account.anchor}`], { root: true });
    // The move's root steps run with a cleared environment, so the variable can't reach them. In this throwaway VM
    // the server's CA joins the system's trusted roots instead, the way a host trusts a private CA.
    expect(account.run(["sh", "-c", `cp ${quote(VM_ANCHOR)} /usr/local/share/ca-certificates/infraternal-test-anchor.crt && /usr/sbin/update-ca-certificates`], { root: true }).status).toBe(0);
    account.target = `${vm.user}@127.0.0.1:${vm.port}`;
    privateKey = readFileSync(vm.key, "utf8");
  } else {
    const host = await startHost({ realHome: true, env: { INFRATERNAL_TEST_TRUST_ANCHOR: account.anchor } });
    account.target = `${process.env.USER ?? "infraternal"}@127.0.0.1:${host.port}`;
    privateKey = host.privateKey;
    stopHost = () => host.stop();
  }
  // The installed user service is started by the account's own manager, not the SSH session, so the manager carries
  // the anchor too until the end of this run. Only a `test-trust-anchor` build reads the variable.
  account.userctl("set-environment", `INFRATERNAL_TEST_TRUST_ANCHOR=${account.anchor}`);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const record: Record<string, unknown> = { vm: Boolean(vm) };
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
    await page.keyboard.type(`${account.target} `, { delay: 5 });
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
        await wizard.locator("[data-secret='key']").fill(privateKey, { timeout: 5_000 });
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
    record.unit = account.userctl("cat", "infraternal-agent.service");
    expect(account.userctl("is-enabled", "infraternal-agent.service")).toBe("enabled");
    expect(account.userctl("is-active", "infraternal-agent.service")).toBe("active");
    record.linger = (account.run(["sh", "-c", "loginctl show-user \"$(id -u)\" -p Linger --value"]).stdout ?? "").trim();
    const status = account.cli("status");
    record.status = status.json ?? status.text;
    expect(status.status, status.text).toBe(0);

    // A restart by the account's own manager comes back connected.
    const before = account.userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service");
    account.userctl("restart", "infraternal-agent.service");
    await expect.poll(() => account.userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service"), { timeout: 30_000 }).not.toBe(before);
    await expect.poll(() => account.cli("status").status, { timeout: 60_000 }).toBe(0);

    // Moving to the system service. Never with a passwordless way to root: the wrong-password step would really run.
    expect(account.run(["sudo", "-n", "true"], { timeout: 10_000 }).status, "this account becomes root without a password").not.toBe(0);
    await signIn(account, page, server.origin);
    const userState = join(account.home, ".local/share/infraternal/state");
    const userHost = hostId(account, userState, false);
    expect(userHost).toMatch(/^[0-9a-f-]{36}$/);
    // The move refuses while this install has open terminals (the web app opens a shell on a host that just became
    // ready). Close them the way a person ends their shells: end each of this install's terminal scopes, then wait
    // until the infraternal agent no longer lists any. Other installs' terminals on a shared build account are not
    // this host's and are left alone.
    const ours = (): string[] => account.userctl("list-units", "--no-legend", "--plain", "infraternal-session-*")
      .split("\n").filter((line) => line.includes(join(account.home, ".local/share/infraternal/"))).map((line) => line.split(" ")[0]!);
    record.openTerminals = ours();
    for (const scope of ours()) account.userctl("stop", scope);
    await expect.poll(() => ours().length, { timeout: 60_000 }).toBe(0);
    // A wrong password ends the move with the user service untouched.
    const pidBeforeMove = account.userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service");
    const wrong = await move(account, page, WRONG_PASSWORD, evidence, "move-wrong");
    record.moveWrong = { exit: wrong.exit, prompt: wrong.prompt, transcript: wrong.transcript };
    expect(wrong.exit, wrong.transcript).toBe(3);
    expect(wrong.transcript).toContain("That password was wrong. Nothing changed on this host.");
    expect(account.userctl("is-active", "infraternal-agent.service")).toBe("active");
    expect(account.userctl("show", "-p", "MainPID", "--value", "infraternal-agent.service")).toBe(pidBeforeMove);
    expect(account.exists("/etc/systemd/system/infraternal-agent.service")).toBe(false);
    // The local checks still pass: the same user service can still move. (`status` is no longer the local overview
    // here: with a saved sign-in it asks the server.)
    const still = account.cli("agent", "move-to-system", "--dry-run");
    record.dryRunAfterWrong = still.json ?? still.text;
    expect(still.status, still.text).toBe(0);

    if (vm) {
      // The real password, inside the throwaway VM only: the system service takes the same host over.
      const password = readFileSync(vm.passwordFile, "utf8").trim();
      const moved = await move(account, page, password, evidence, "move-root");
      record.moveRoot = { exit: moved.exit, prompt: moved.prompt, transcript: moved.transcript.replaceAll(password, "<password>") };
      expect(moved.exit, moved.transcript.replaceAll(password, "<password>")).toBe(0);
      expect(moved.transcript).toContain("This host now runs the infraternal agent as the system service.");
      expect(moved.transcript).toContain(join(account.home, ".local/share/infraternal/sessions"));
      const systemctl = (...args: string[]): string => (account.run(["systemctl", ...args], { root: true, timeout: 30_000 }).stdout ?? "").trim();
      expect(systemctl("is-active", "infraternal-agent.service")).toBe("active");
      expect(account.exists(account.unitFile)).toBe(false);
      expect(account.exists(join(account.home, ".local/share/infraternal/state"))).toBe(false);
      expect(hostId(account, "/var/lib/infraternal/state", true)).toBe(userHost);
      const rootStatus = account.run(["/usr/local/bin/infraternal", "status", "--json"], { root: true });
      record.rootStatus = rootStatus.stdout;
      expect(rootStatus.status, `${rootStatus.stdout}\n${rootStatus.stderr}`).toBe(0);
      record.systemUnit = systemctl("cat", "infraternal-agent.service");
      await page.goto(server.origin);
      await page.screenshot({ path: join(evidence, "after-move.png") });
      return;
    }

    const hold = process.env.USER_MODE_HOLD_FILE;
    if (hold) {
      writeFileSync(join(evidence, "server.json"), JSON.stringify({ origin: server.origin, dataDir: server.dataDir, target: account.target }));
      while (existsSync(hold)) await new Promise((resolve) => setTimeout(resolve, 2_000)); // sleep: hand-check window, ended by removing the file
    }

    const removal = account.cli("uninstall", "--agent", "--yes");
    record.uninstall = removal.json ?? removal.text;
    expect(removal.status, removal.text).toBe(0);
    expect(account.exists(account.unitFile)).toBe(false);
    expect(account.exists(join(account.home, ".local/share/infraternal"))).toBe(false);
  } finally {
    // A run cut off after Add host must not leave its user service behind for the next run on this account. The VM
    // is deleted after the run, so only this machine's account needs it.
    if (!vm && account.exists(account.unitFile) && account.exists(account.launcher)) account.run([account.launcher, "uninstall", "--agent", "--yes"]);
    if (!vm) account.userctl("unset-environment", "INFRATERNAL_TEST_TRUST_ANCHOR");
    // The run's sign-in key goes with the run: a key for a server that is gone would make the next run's `status`
    // try to reach it.
    if (!vm) rmSync(credentials, { force: true });
    writeFileSync(join(evidence, "record.json"), JSON.stringify(record, null, 2));
    try { await context.close(); }
    finally { stopHost(); await server.dispose(); }
  }
});
