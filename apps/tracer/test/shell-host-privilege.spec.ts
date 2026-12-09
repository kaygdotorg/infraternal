// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Production-build proof that a rootless host can be raised to full access from the app shell with a password (#824, D274,
 * D376). Before #824 nothing in the shell offered it: the server endpoints existed, but no page called them.
 *
 * The routed server lists one rootless Linux host and answers `/remote/hosts/privilege/*` like the real one. Its seal key is
 * a real X25519 key held by this spec, so `finish` opens the sealed password exactly as the host's infraternal agent would
 * and checks it is the one typed, bound to that host, attempt and method, and that the request carries no readable password.
 */
import { createDecipheriv, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, type KeyObject } from "node:crypto";
import { expect, test, type Page } from "playwright/test";
import { decodeMuxedFrame, encodeMuxedFrame } from "../../../packages/protocol/src/codec";
import { addHostApprovalPasskey } from "./host-approval-fixture";
import { tracerEvidencePath } from "./evidence-path";

/** The routed host: rootless until the upgrade hands it over. */
const HOST = { id: "33333333-4444-5555-6666-777777777777", name: "build-07", user: "kayg", os: "Debian GNU/Linux 13" } as const;
/** The attempt id the routed `begin` hands out. */
const ATTEMPT = "0123456789abcdef0123456789abcdef";
/** The password the person types. */
const SECRET = "correct horse battery";
/** Every password any case types, the wrong one and a half-typed one included: none may ever leave the page readable. */
const TYPED = [SECRET, "not it", "half typed"];

/** The readable forms a typed password could take on the wire: as is, URL-encoded, form-encoded and base64. */
const leakForms = TYPED.flatMap((typed) => [typed, encodeURIComponent(typed), typed.replaceAll(" ", "+"), Buffer.from(typed).toString("base64")]);
/** Where a readable password was seen in this case: a request's URL, header or body, or a WebSocket frame the page sent. */
let leaks: string[] = [];
/** Checks still reading a request's headers when the case ends. */
let pendingChecks: Promise<void>[] = [];
/** Records `where` when `data` holds any readable form of a typed password. */
function watchFor(where: string, data: string | Buffer | null | undefined): void {
  if (!data) return;
  const text = typeof data === "string" ? data : data.toString("latin1");
  const utf8 = typeof data === "string" ? data : data.toString("utf8");
  for (const form of leakForms) if (text.includes(form) || utf8.includes(form)) leaks.push(`${where} holds ${JSON.stringify(form)}`);
}

test.beforeEach(({ page }) => {
  leaks = [];
  pendingChecks = [];
  // Every request the page makes, not only the privilege routes: URL, all headers and the body.
  page.on("request", (request) => {
    watchFor(`URL of ${request.url()}`, request.url());
    watchFor(`body of ${request.url()}`, request.postDataBuffer());
    pendingChecks.push(request.allHeaders().then((headers) => {
      for (const [name, value] of Object.entries(headers)) watchFor(`header ${name} of ${request.url()}`, value);
    }, () => undefined));
  });
});

test.afterEach(async () => {
  await Promise.all(pendingChecks);
  expect(leaks).toEqual([]);
});

/** Opens a v1 seal the way `privilege_seal.rs` does, with the host's private key. */
function openSeal(sealed: Buffer, hostKey: KeyObject, sealPublic: Buffer, method: string): string {
  expect(sealed[0]).toBe(1);
  const ePub = sealed.subarray(1, 33);
  const nonce = sealed.subarray(33, 45);
  const body = sealed.subarray(45, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const peer = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), ePub]), format: "der", type: "spki" });
  const dh = diffieHellman({ privateKey: hostKey, publicKey: peer });
  const host = Buffer.from(HOST.id.replaceAll("-", ""), "hex");
  const attempt = Buffer.from(ATTEMPT, "hex");
  const key = Buffer.from(hkdfSync("sha256", dh, Buffer.concat([ePub, sealPublic]), Buffer.concat([Buffer.from("infraternal privilege seal v1"), host, attempt, Buffer.from(method)]), 32));
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(Buffer.concat([Buffer.from("ifpriv1"), host, attempt, Buffer.from(method)]));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString();
}

/** What a case can read back from the routed server. */
interface Fixture { calls: string[]; opened: string[]; answered: string[]; rename(name: string): void; releaseFinish(): void; releaseFirstProbe(): void; releaseBegin(): void }

/** How the routed server behaves for one case. */
interface Options {
  /** The first `finish` answers "wrong", as for a mistyped password. */
  wrongFirst?: boolean;
  /** `status` says "installing" for ever, so the upgrade never ends while the case watches. */
  endless?: boolean;
  /** The first `probe` (the one when the pane opens) answers only once the case calls `releaseFirstProbe`, and says the host is unreachable. */
  slowFirstProbe?: boolean;
  /** The host lets this account use sudo without a password: no seal key, nothing sealed. */
  passwordless?: boolean;
  /** `finish` answers only once the case calls `releaseFinish`, so the step before it can be looked at. */
  holdFinish?: boolean;
  /** `begin` answers only once the case calls `releaseBegin`, and then refuses: one terminal is open on the host. */
  refuseBegin?: boolean;
}

/** Routes the host list, the host actions and the privilege endpoints, then opens the product shell. */
async function open(page: Page, theme: string, options: Options = {}): Promise<Fixture> {
  await page.request.post("/__mock/reset");
  await addHostApprovalPasskey(page);
  const calls: string[] = [];
  const opened: string[] = [];
  const answered: string[] = [];
  let releaseFirstProbe: () => void = () => undefined;
  const firstProbeHeld = new Promise<void>((resolve) => { releaseFirstProbe = resolve; });
  let probes = 0;
  let releaseFinish: () => void = () => undefined;
  const finishHeld = new Promise<void>((resolve) => { releaseFinish = resolve; });
  let releaseBegin: () => void = () => undefined;
  const beginHeld = new Promise<void>((resolve) => { releaseBegin = resolve; });
  const word = options.passwordless ? "sudo-nopasswd" : "sudo";
  let mode: "rootless" | "rootful" = "rootless";
  let name: string = HOST.name;
  let push: (() => void) | undefined;
  let tries = 0;
  let polls = 0;
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  const sealPublic = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  await page.route("**/remote/hosts/actions", (route) => route.fulfill({ json: { id: "remote.host.remove", label: "Remove host" } }));
  await page.route("**/remote/hosts/privilege/**", async (route) => {
    const path = new URL(route.request().url()).pathname.split("/").pop()!;
    const raw = route.request().postData() ?? "";
    calls.push(path);
    // The password never travels readable, whatever the step.
    expect(raw).not.toContain(SECRET);
    expect(route.request().headers()["content-type"]).toBe("application/json");
    const body = JSON.parse(raw || "{}") as Record<string, unknown>;
    if (path === "probe") {
      probes += 1;
      if (options.slowFirstProbe && probes === 1) {
        await firstProbeHeld;
        await route.fulfill({ status: 503, body: "" });
        answered.push("probe");
        return;
      }
      await route.fulfill({ json: { full: false, method: word, denied: false, retryAfter: null } });
      answered.push("probe");
      return;
    }
    if (path === "begin") {
      expect(body).toEqual({ host: HOST.id });
      if (options.refuseBegin) {
        await beginHeld;
        return route.fulfill({ json: { outcome: "terminals", open: 1 } });
      }
      return route.fulfill({ json: {
        attempt: ATTEMPT, method: word, sealKey: options.passwordless ? null : sealPublic.toString("base64"), expires: Math.floor(Date.now() / 1000) + 900,
        approval: { ceremony: `promote-${calls.length}`, options: { publicKey: { challenge: "AQID", rpId: "localhost", allowCredentials: [] } } },
      } });
    }
    if (path === "finish") {
      expect(typeof body.ceremony).toBe("string");
      expect(body.proof).toBeTruthy();
      if (options.holdFinish) await finishHeld;
      if (options.passwordless) expect(body.sealed).toBeUndefined();
      else opened.push(openSeal(Buffer.from(String(body.sealed), "base64"), privateKey, sealPublic, "sudo"));
      tries += 1;
      if (options.wrongFirst && tries === 1) return route.fulfill({ json: { outcome: "wrong", method: "sudo", retryAfter: null } });
      return route.fulfill({ json: { outcome: "started", method: "sudo" } });
    }
    if (path === "status") {
      polls += 1;
      if (options.endless) return route.fulfill({ json: { state: "rooted", step: "installing" } });
      if (polls < 3) return route.fulfill({ json: { state: "rooted", step: polls === 1 ? "installing" : "handover" } });
      mode = "rootful";
      push?.();
      return route.fulfill({ json: { state: "handed_over", step: "done" } });
    }
    if (path === "cancel") return route.fulfill({ status: 204 });
    return route.fulfill({ status: 404 });
  });
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    socket.onMessage((message) => {
      // Every frame the page sends on the socket, whatever it is for.
      watchFor("a WebSocket frame", message);
      if (typeof message !== "string") {
        const { frame } = decodeMuxedFrame(message);
        if (frame.type === "Subscribe" && JSON.parse(new TextDecoder().decode(frame.filterJson)).topic === "remote.hosts") {
          push = () => socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Event", subId: frame.subId, eventJson: new TextEncoder().encode('{"type":"changed"}') })));
          return;
        }
        if (frame.type === "Call" && frame.actionId === "remote.host.list") {
          const hosts = [{ id: HOST.id, name, user: HOST.user, os: HOST.os, mode, online: true }];
          socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Result", callId: frame.callId, ok: true, json: new TextEncoder().encode(JSON.stringify({ hosts, next: null })) })));
          return;
        }
      }
      server.send(message);
    });
    server.onMessage((message) => socket.send(message));
  });
  const metadata = page.waitForResponse((response) => response.url().endsWith("/remote/hosts/actions"));
  await page.goto(`/?mock=1&proto=product&fresh=1&bg=none&theme=${theme}`);
  await (await metadata).finished();
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => Boolean(push)).toBe(true);
  return { calls, opened, answered, rename: (next) => { name = next; push?.(); }, releaseFinish, releaseFirstProbe, releaseBegin };
}

/** Waits until a step transition has finished, so a screenshot shows one step and not the crossfade. */
async function settled(page: Page): Promise<void> {
  await expect(page.locator(".cl-pv-pane")).toHaveCount(1);
  await page.waitForFunction(() => (document.querySelector(".sh-host-access")?.getAnimations({ subtree: true }) ?? []).every((animation) => animation.playState !== "running"));
}

/** Types the password and confirms, the way a person does. */
async function sendPassword(page: Page, secret: string): Promise<void> {
  const field = page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` });
  // The step transition keeps the outgoing step for its slide; type into the one that stays.
  await expect(field).toHaveCount(1);
  await expect(field).toBeVisible();
  await field.fill(secret);
  await page.getByRole("button", { name: "Give full access" }).click();
}

for (const [width, theme] of [[1440, "dark"], [1440, "light"], [393, "dark"], [393, "light"]] as const) {
  test.describe(`at ${width} ${theme}`, () => {
  test.use({ viewport: { width, height: width < 500 ? 852 : 900 }, deviceScaleFactor: width < 500 ? 3 : 2, hasTouch: width < 500, isMobile: width < 500 });
  test(`a rootless host gets full access from Console with a sudo password`, async ({ page }) => {
    const fixture = await open(page, theme);
    const row = page.locator(".sh-root").getByText("Allow full access", { exact: true });
    await expect(row).toBeVisible({ timeout: 20_000 });
    await row.click();
    // Consent first: nothing is asked of the server until the person continues.
    await expect(page.getByText(`Right now the infraternal agent on ${HOST.name} runs without special privileges.`, { exact: false })).toBeVisible();
    await settled(page);
    await page.screenshot({ path: tracerEvidencePath("shell-host-privilege", `consent-${width}-${theme}.png`) });
    expect(fixture.calls.filter((c) => c === "begin")).toEqual([]);
    await page.getByRole("button", { name: "Continue" }).click();
    const field = page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` });
    await expect(field).toBeVisible();
    // A password for another machine, used once: Safari must not offer "Use Strong Password?", managers must not save it.
    await expect(field).toHaveAttribute("type", "password");
    await expect(field).toHaveAttribute("autocomplete", "current-password");
    await expect(field).toHaveAttribute("data-1p-ignore", "");
    await expect(field).toHaveAttribute("data-form-type", "other");
    await settled(page);
    await page.screenshot({ path: tracerEvidencePath("shell-host-privilege", `password-${width}-${theme}.png`) });
    await sendPassword(page, SECRET);
    await expect(page.getByText(`${HOST.name} now has full access.`)).toBeVisible({ timeout: 20_000 });
    await settled(page);
    await page.screenshot({ path: tracerEvidencePath("shell-host-privilege", `done-${width}-${theme}.png`) });
    expect(fixture.opened).toEqual([SECRET]);
    // One probe when the pane opens (an offline host is said at once), one for the password step, then the try.
    expect(fixture.calls.filter((c) => c !== "status")).toEqual(["probe", "probe", "begin", "finish"]);
    expect(fixture.calls).toContain("status");
    // The host list now says rootful, so the offer is gone.
    await expect(page.locator(".sh-root").getByText("Allow full access", { exact: true })).toHaveCount(0, { timeout: 10_000 });
  });
  });
}

test("a wrong sudo password asks again on the same step, and the next try works", async ({ page }) => {
  const fixture = await open(page, "dark", { wrongFirst: true });
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await sendPassword(page, "not it");
  await expect(page.getByText("That password didn't work. Try again.")).toBeVisible({ timeout: 20_000 });
  await sendPassword(page, SECRET);
  await expect(page.getByText(`${HOST.name} now has full access.`)).toBeVisible({ timeout: 20_000 });
  expect(fixture.opened).toEqual(["not it", SECRET]);
  expect(fixture.calls.filter((c) => c === "begin").length).toBe(2);
});

for (const how of ["Cancel", "Escape"] as const) {
  test(`a typed password is cleared when the pane closes by ${how}`, async ({ page }) => {
    const fixture = await open(page, "dark");
    await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
    await page.getByRole("button", { name: "Continue" }).click();
    const field = page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` });
    await expect(field).toHaveCount(1);
    await field.fill(SECRET);
    // Keep the element itself: the window goes away with the pane, but the node must not keep the password.
    const node = await field.elementHandle();
    if (how === "Cancel") await page.getByRole("button", { name: "Cancel" }).click();
    else await field.press("Escape");
    await expect(page.locator(".sh-host-access")).toHaveCount(0);
    expect(await node!.evaluate((input) => (input as HTMLInputElement).value)).toBe("");
    // Nothing was tried, and the attempt opened for the step was given back.
    expect(fixture.calls).not.toContain("finish");
    await expect.poll(() => fixture.calls.includes("cancel")).toBe(true);
  });
}

test("a double click on Continue asks the host once", async ({ page }) => {
  const fixture = await open(page, "dark");
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).dblclick();
  await expect(page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` })).toBeVisible();
  await expect.poll(() => fixture.calls.filter((c) => c === "begin").length).toBe(1);
  // One probe when the pane opened, one for the single Continue.
  expect(fixture.calls.filter((c) => c === "probe")).toEqual(["probe", "probe"]);
});

test("a slow answer from an earlier step never replaces the password step", async ({ page }) => {
  const fixture = await open(page, "dark", { slowFirstProbe: true });
  const late = page.waitForResponse((response) => response.url().endsWith("/privilege/probe") && response.status() === 503);
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  const field = page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` });
  await expect(field).toBeVisible();
  await expect(field).toHaveCount(1);
  await field.fill("half typed");
  // The probe sent when the pane opened answers only now, after the password step is drawn, that the host can't be reached.
  // Let the page handle it fully before looking.
  fixture.releaseFirstProbe();
  await (await late).finished();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(fixture.answered).toEqual(["probe", "probe"]);
  await expect(page.locator(".cl-pv-pane")).toHaveCount(1);
  await expect(page.getByText(`${HOST.name} can't be reached right now`)).toHaveCount(0);
  await expect(field).toHaveValue("half typed");
});

test("passwordless sudo never speaks of a password while it checks", async ({ page }) => {
  const fixture = await open(page, "dark", { passwordless: true, holdFinish: true });
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("Confirm with your passkey")).toBeVisible();
  await page.getByRole("button", { name: "Give full access" }).click();
  const progress = page.locator(".cl-pv-runs");
  await expect(progress).toContainText(`Checking sudo on ${HOST.name}…`, { timeout: 20_000 });
  await expect(progress).not.toContainText("password");
  fixture.releaseFinish();
  await expect(page.getByText(`${HOST.name} now has full access.`)).toBeVisible({ timeout: 20_000 });
  expect(fixture.opened).toEqual([]);
});

test("a refusal that arrives while the password is typed leaves no password behind", async ({ page }) => {
  const fixture = await open(page, "dark", { refuseBegin: true });
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  const field = page.getByRole("textbox", { name: `Your sudo password for ${HOST.user}` });
  await expect(field).toHaveCount(1);
  await field.fill(SECRET);
  // Keep the element itself: the step it is on slides out and is dropped, but the node must not keep the password.
  const node = await field.elementHandle();
  fixture.releaseBegin();
  await expect(page.getByText(`Close the open terminal on ${HOST.name} first.`, { exact: false })).toBeVisible({ timeout: 20_000 });
  expect(await node!.evaluate((input) => (input as HTMLInputElement).value)).toBe("");
  expect(fixture.calls).not.toContain("finish");
});

test("closing the pane mid-upgrade stops following it", async ({ page }) => {
  const fixture = await open(page, "dark", { endless: true });
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await page.getByRole("button", { name: "Continue" }).click();
  await sendPassword(page, SECRET);
  await expect(page.getByText(`Installing the system service on ${HOST.name}…`)).toBeVisible({ timeout: 20_000 });
  await page.locator(".cl-pv-runs").dispatchEvent("keydown", { key: "Escape", bubbles: true });
  await expect(page.locator(".sh-host-access")).toHaveCount(0);
  const seen = fixture.calls.filter((c) => c === "status").length;
  // sleep: proving an absence needs time to pass; the service asks once a second, so 2.5 s would show two more asks.
  await page.waitForTimeout(2_500);
  expect(fixture.calls.filter((c) => c === "status").length).toBeLessThanOrEqual(seen + 1);
});

test("the window's heading follows the name the host reports after it was added by address", async ({ page }) => {
  const fixture = await open(page, "dark");
  await page.locator(".sh-root").getByText("Allow full access", { exact: true }).click();
  await expect(page.getByRole("heading", { name: `Full access on ${HOST.name}` })).toBeVisible();
  fixture.rename("build-07.lan");
  await expect(page.getByRole("heading", { name: "Full access on build-07.lan" })).toBeVisible({ timeout: 10_000 });
});

test("the palette finds the upgrade by the host's name", async ({ page }) => {
  await open(page, "dark");
  await expect(page.locator(".sh-root").getByText("Allow full access", { exact: true })).toBeVisible({ timeout: 20_000 });
  await page.keyboard.press("Control+Shift+K");
  await expect(page.locator("#palette-input")).toBeVisible();
  await page.locator("#palette-input").fill(`full access ${HOST.name}`);
  await page.getByRole("option").filter({ hasText: `Allow full access on ${HOST.name}` }).click();
  await expect(page.getByRole("button", { name: "Continue" })).toBeVisible();
});
