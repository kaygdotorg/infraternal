// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The join-link page for a host's request (contracts/join-link.md §3, §7, D498, #801), on the preview build.
 *
 * The page's join engine (WebAssembly in production) is replaced by `window.__tracerJoinEngineDouble`, which the
 * preview build alone reads (src/join-engine.ts). That keeps these specs about the page: what it shows before and after
 * the tag check, which refusal it says, that no host request is ever answered here (web never, kayg 2026-12-11 18:20:
 * no add, no new keys, no reconnect; the page names the request and says where to approve it), and that the link's
 * secret never reaches the server. The engine's own checks are tested in crates/infraternal-browser-peer and
 * crates/infraternal-roster.
 */
import { expect, test, type Page, type Request } from "playwright/test";
import { expectKeyValueWrapping } from "./helpers/key-value-wrapping";
import { tracerEvidencePath } from "./evidence-path";

/** The request's user code. */
const CODE = "AbCdEfGhIjKlMnOp";
/** The link's secret as `k` carries it: 43 base64url characters, canonical (the last one's spare bits are 0). */
const KEY = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
/** The join link the host shows, as a path on this origin. */
const LINK = `/#join=${CODE}&k=${KEY}`;
/** A key fingerprint in the shape the review carries. */
const FINGERPRINT = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde";

/** Unpadded base64url of `length` bytes of `fill`. */
const b64 = (length: number, fill: number): string => Buffer.from(new Uint8Array(length).fill(fill)).toString("base64url");
/** The start fields the host sent, as the server returns them. */
const LINK_FIELDS = { offer: b64(90, 1), identity_key: b64(1984, 2), tag_machine: b64(32, 3) };

/** How the stand-in engine answers. */
interface EngineConfig {
  /** The checked offer's name and mode. */
  name?: string;
  mode?: "system" | "user";
  uid?: number;
  /** A refusal from `open`: `mismatch`, `unavailable`. */
  openFailure?: string;
  /** A refusal from `roster`: `no-roster`, `roster`. */
  rosterFailure?: string;
  /** The operation for each roster read in turn; the last one repeats. */
  operations?: string[];
  /** True: `open` waits until the spec sets `window.__joinDoubleOpen = true`. */
  holdOpen?: boolean;
}

/** What the stand-in engine saw. */
interface EngineState {
  opened: number[][];
  secretNow: number[];
  rosterReads: number;
  released: number;
  freed: number;
}

/** Install the stand-in engine before the page's code runs. */
async function installEngine(page: Page, config: EngineConfig = {}): Promise<void> {
  await page.addInitScript((config: EngineConfig) => {
    const state = { opened: [] as number[][], secret: undefined as Uint8Array | undefined, rosterReads: 0, released: 0, freed: 0 };
    Object.defineProperty(window, "__joinDoubleState", { configurable: true, get: () => ({ ...state, secretNow: state.secret ? [...state.secret] : [] }) });
    (window as unknown as { __tracerJoinEngineDouble: unknown }).__tracerJoinEngineDouble = {
      async open(secret: Uint8Array) {
        state.opened.push([...secret]);
        state.secret = secret;
        if (config.holdOpen) {
          while (!(window as { __joinDoubleOpen?: boolean }).__joinDoubleOpen) await new Promise((done) => setTimeout(done, 20));
        }
        if (config.openFailure) throw { failure: config.openFailure };
        return {
          name: config.name ?? "build-01",
          mode: config.mode ?? "system",
          uid: config.uid,
          inMesh: true,
          operation: () => {
            const operations = config.operations ?? ["add"];
            return operations[Math.min(state.rosterReads, operations.length) - 1]!;
          },
          free: () => { state.freed += 1; },
        };
      },
      async roster() {
        state.rosterReads += 1;
        if (config.rosterFailure) throw { failure: config.rosterFailure };
        return { generation: state.rosterReads, release: () => { state.released += 1; } };
      },
    };
  }, config);
}

/** The stand-in engine's record. */
function engineState(page: Page): Promise<EngineState> {
  return page.evaluate(() => (window as unknown as { __joinDoubleState: EngineState }).__joinDoubleState);
}

/** Every request the page sent, with its body, for the "the key never leaves" checks. */
interface Seen {
  lines: string[];
  bodies: string[];
  /** The address bar's fragment when each `/auth/` request went out. */
  fragments: string[];
  proposals: Array<Record<string, unknown>>;
  statusReads: number;
  approvalStarts: number;
  approvalFinishes: number;
}

/**
 * The server: a signed-in owner and one pending host request with its link fields. The approver's link calls are
 * answered too, only so a spec can count them: the page must never make one.
 */
async function mockServer(page: Page, options: {
  review?: Record<string, unknown>;
  signedIn?: boolean;
} = {}): Promise<Seen> {
  const seen: Seen = { lines: [], bodies: [], fragments: [], proposals: [], statusReads: 0, approvalStarts: 0, approvalFinishes: 0 };
  page.on("request", (request: Request) => {
    seen.lines.push(request.url());
    seen.bodies.push(request.postData() ?? "");
    if (new URL(request.url()).pathname.startsWith("/auth/")) seen.fragments.push(new URL(page.url()).hash);
  });
  if (options.signedIn !== false) {
    await page.route("**/auth/status", route => route.fulfill({ json: { setup_required: false } }));
    await page.route("**/auth/session", route => route.fulfill({ json: {
      user_id: "11111111-1111-4111-8111-111111111111",
      username: "fixture_owner",
      display_name: "Fixture owner",
      device: "Browser",
      fresh: Math.floor(Date.now() / 1000),
    } }));
  }
  await page.route("**/auth/device-inspect", route => route.fulfill({ json: {
    kind: "join_machine", hostname: "build-01", mode: "system", key_fingerprint: FINGERPRINT, link: LINK_FIELDS, ...options.review,
  } }));
  await page.route("**/auth/device-approve-start", async route => {
    seen.approvalStarts += 1;
    await route.fulfill({ json: { ceremony: "fixture", options: { publicKey: {
      challenge: "AQID", rpId: "localhost", allowCredentials: [], timeout: 30_000, userVerification: "required",
    } } } });
  });
  await page.route("**/auth/device-approve-finish", async route => {
    seen.approvalFinishes += 1;
    await route.fulfill({ json: { ok: true } });
  });
  await page.route("**/auth/link-propose", async route => {
    seen.proposals.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({ status: 401, json: { error: "unexpected" } });
  });
  await page.route("**/auth/link-status", async route => {
    seen.statusReads += 1;
    await route.fulfill({ status: 401, json: { error: "unexpected" } });
  });
  return seen;
}

/** The secret's 32 bytes, as the page decodes `k`. */
const SECRET = [...Buffer.from(KEY, "base64url")];
/** Every way the key could be written into a request: as sent, as standard base64, as hex. */
const KEY_FORMS = [KEY, Buffer.from(KEY, "base64url").toString("base64").replace(/=+$/, ""), Buffer.from(KEY, "base64url").toString("hex")];

/** True when no request line or body carries the link's key in any form. */
function keyNeverSent(seen: Seen): boolean {
  return [...seen.lines, ...seen.bodies].every(text => KEY_FORMS.every(form => !text.includes(form)));
}

/** An Approve control, which no host screen has. */
const APPROVE = (page: Page) => page.getByRole("button", { name: "Approve", exact: true });
/** The add title for build-01. */
const TITLE = "Add build-01";
/** Where every host screen says to approve instead of the page. */
const APPROVE_ON_A_DEVICE = "Approve it on one of your devices: in the infraternal app, the CLI or the browser extension.";
/** A host already live and equal in the roster, which asks only to trust it again. */
const ANCHOR = { operations: ["anchor"] };

test("a link opened signed out signs in within the page, and the key never reaches the server", async ({ page }) => {
  // Sign an owner up on the test double, then drop the cookies: the link then opens a signed-out page.
  const context = page.context();
  await context.request.post("/__mock/reset");
  const setup = await (await context.request.get("/__mock/setup-token")).json() as { setup_token: string };
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  await page.goto("/?mock=1");
  await page.locator("#setup-token").fill(setup.setup_token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("join_link_test");
  await page.locator("#setup-display-name").fill("Join link test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();
  await context.clearCookies();

  await installEngine(page);
  const seen = await mockServer(page, { signedIn: false });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  // The address bar was already the bare origin when the first request went out.
  expect(page.url()).toBe(new URL("/", page.url()).href);
  expect(seen.fragments.length).toBeGreaterThan(0);
  expect(seen.fragments.every(fragment => fragment === "")).toBe(true);
  const before = page.url();
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  // Sign-in happened in this page: no navigation, and the secret reached the engine intact, then was zeroed.
  expect(page.url()).toBe(before);
  const engine = await engineState(page);
  expect(engine.opened).toEqual([SECRET]);
  expect(engine.secretNow.every(byte => byte === 0)).toBe(true);
  expect(keyNeverSent(seen)).toBe(true);
});

test("only \"Checking…\" shows until the tag passes, then the host it checked", async ({ page }) => {
  await installEngine(page, { holdOpen: true, ...ANCHOR });
  await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("status")).toHaveText("Checking…");
  await expect(page.getByText("build-01")).toHaveCount(0);
  await expect(APPROVE(page)).toHaveCount(0);
  await page.evaluate(() => { (window as { __joinDoubleOpen?: boolean }).__joinDoubleOpen = true; });
  await expect(page.getByRole("heading", { name: "Reconnect build-01" })).toBeVisible();
  const facts = page.getByRole("list", { name: "Device to approve" });
  await expect(facts.getByText("System service", { exact: true })).toBeVisible();
  await expect(page.getByText(APPROVE_ON_A_DEVICE)).toBeVisible();
  await expect(APPROVE(page)).toHaveCount(0);
});

test("an add, new keys or a reconnect is approved on a device, never on this page", async ({ page }) => {
  for (const [operation, title, lede] of [
    ["add", TITLE, "build-01 asked to join. It waits until you approve."],
    ["replace", "New keys for build-01", "build-01 asked to use new keys. It waits until you approve."],
    ["anchor", "Reconnect build-01", "build-01 is already in your roster and asked to trust it again. It waits until you approve."],
  ] as const) {
    await installEngine(page, { operations: [operation] });
    const seen = await mockServer(page);
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("heading", { name: title })).toBeVisible();
    await expect(page.getByText(lede)).toBeVisible();
    await expect(page.getByText(APPROVE_ON_A_DEVICE)).toBeVisible();
    await expect(APPROVE(page)).toHaveCount(0);
    // The page let go of the request and its head at once, and sent nothing for it.
    const engine = await engineState(page);
    expect(engine.freed).toBe(1);
    expect(engine.released).toBe(engine.rosterReads);
    expect(seen.approvalStarts).toBe(0);
    expect(seen.proposals).toHaveLength(0);
    expect(seen.statusReads).toBe(0);
    expect(keyNeverSent(seen)).toBe(true);
    expect(engine.secretNow.every(byte => byte === 0)).toBe(true);
    await page.getByRole("button", { name: "Back to infraternal" }).click();
    await expect(page.getByRole("heading", { name: title })).toHaveCount(0);
  }
});

test("a link whose tag or offer doesn't check offers no approval and says to start again", async ({ page }) => {
  await installEngine(page, { openFailure: "mismatch" });
  await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveText("This link doesn't match the request. Start again on the device.");
  await expect(APPROVE(page)).toHaveCount(0);
  expect((await engineState(page)).secretNow.every(byte => byte === 0)).toBe(true);
});

test("a server review that differs from the checked offer is a mismatch", async ({ page }) => {
  for (const config of [{ name: "build-02" }, { mode: "user" as const, uid: 1000 }]) {
    await installEngine(page, config);
    await mockServer(page);
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("alert")).toHaveText("This link doesn't match the request. Start again on the device.");
    await expect(APPROVE(page)).toHaveCount(0);
  }
});

test("each roster refusal says why, with no Approve control", async ({ page }) => {
  const texts: Record<string, string> = {
    "refuse:retired": "This device was removed. Set it up again with a new installation.",
    "refuse:keys-in-use": "This device's keys are already in use. Set it up again with new keys.",
    "refuse:remove-first": "Remove build-01, then set it up again.",
    "refuse:host-limit": "Your roster can't take more devices. Remove one, then try again.",
    "refuse:key-history-full": "This roster has replaced too many host keys. Start a fresh roster to add more.",
  };
  for (const [operation, text] of Object.entries(texts)) {
    await installEngine(page, { operations: [operation] });
    await mockServer(page);
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("alert")).toHaveText(text);
    await expect(APPROVE(page)).toHaveCount(0);
  }
});

test("a key replacement shows how the host runs", async ({ page }) => {
  await installEngine(page, { operations: ["replace"], mode: "user", uid: 1000 });
  await mockServer(page, { review: { mode: "user" } });
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "New keys for build-01" })).toBeVisible();
  await expect(page.getByText("User service (uid 1000)", { exact: true })).toBeVisible();
});

test("without a roster, or on a build that can't check links, the browser says it can't check the link", async ({ page }) => {
  for (const [config, text] of [
    [{ rosterFailure: "no-roster" }, "This browser doesn't have your roster yet, so it can't check this link. Sign in again, then open the link again."],
    [{ rosterFailure: "roster" }, "Your roster didn't pass this browser's check, so it can't check this link."],
    [{ openFailure: "unavailable" }, "This browser can't check this link. Update the server, then open the link again."],
  ] as const) {
    await installEngine(page, config);
    await mockServer(page);
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("alert")).toHaveText(text);
    await expect(APPROVE(page)).toHaveCount(0);
  }
});

test("Escape returns to the app and lets the request go", async ({ page }) => {
  await installEngine(page);
  const seen = await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  expect(seen.approvalStarts).toBe(0);
  const engine = await engineState(page);
  expect(engine.freed).toBe(1);
  expect(engine.released).toBe(1);
});

test("the longest host name wraps inside the card", async ({ page }) => {
  const name = "w".repeat(128);
  await installEngine(page, { name });
  await mockServer(page, { review: { hostname: name } });
  await page.goto(LINK);
  await expect(page.locator("#device-approval-title")).toContainText(name);
  const [title, card] = await page.evaluate(() => [".device-approval-title", ".auth-card"].map(selector => {
    const box = document.querySelector<HTMLElement>(selector)!.getBoundingClientRect();
    return { left: box.left, right: box.right };
  }));
  expect(title!.left).toBeGreaterThanOrEqual(card!.left);
  expect(title!.right).toBeLessThanOrEqual(card!.right);
});

test("a host request without a join link can't be approved here", async ({ page }) => {
  await installEngine(page);
  const seen = await mockServer(page, { review: { link: null } });
  await page.goto(LINK);
  await expect(page.getByRole("alert")).toHaveText("Scan the code on the device's screen to approve.");
  await expect(APPROVE(page)).toHaveCount(0);
  // The secret was dropped without reaching any engine.
  expect((await engineState(page)).opened).toEqual([]);
  expect(seen.approvalStarts).toBe(0);
});

test("a link without its key opens no approval for a host request that has one", async ({ page }) => {
  await installEngine(page);
  await mockServer(page);
  await page.goto(`/#join=${CODE}`);
  await expect(page.getByRole("alert")).toHaveText("This link is incomplete. Copy or scan it again from the device.");
  await expect(APPROVE(page)).toHaveCount(0);
});

test("a link that is not exactly the join-link shape is refused before any request", async ({ page }) => {
  let authRequests = 0;
  await page.route("**/auth/**", async route => { authRequests += 1; await route.fulfill({ json: {} }); });
  for (const link of [`/#join=${CODE}&k=${KEY.slice(1)}`, `/#k=${KEY}&join=${CODE}`, `/?a=1#join=${CODE}&k=${KEY}`, `/#join=${CODE}&k=${KEY.slice(0, -1)}B`]) {
    await page.goto("about:blank");
    await page.goto(link);
    await expect(page.getByRole("alert")).toHaveText("This link is incomplete. Copy or scan it again from the device.");
    expect(new URL(page.url()).hash).toBe("");
  }
  expect(authRequests).toBe(0);
});

for (const profile of [
  { name: "desktop", viewport: { width: 1440, height: 900 }, touch: false },
  { name: "phone", viewport: { width: 393, height: 852 }, touch: true },
] as const) {
  for (const scheme of ["dark", "light"] as const) {
    test(`the review lines up and stays readable: ${profile.name} ${scheme}`, async ({ browser }) => {
      const context = await browser.newContext({ viewport: profile.viewport, colorScheme: scheme, deviceScaleFactor: 2, hasTouch: profile.touch, isMobile: profile.touch });
      const page = await context.newPage();
      await installEngine(page, { name: "home-a-machine-01" });
      await mockServer(page, { review: { hostname: "home-a-machine-01" } });
      await page.goto(LINK);
      await expect(page.locator("#device-approval-title")).toContainText("home-a-machine-01");
      const rows = page.locator("#device-approval-facts .ui-kv-row");
      await expect(rows).toHaveCount(1);
      await expectKeyValueWrapping(rows, `join link ${profile.name} ${scheme}`);
      await expect(page.getByText(APPROVE_ON_A_DEVICE)).toBeVisible();
      const edges = await page.evaluate(() => ["#device-approval-title", "#device-approval-lede", ".device-approval-kv", ".device-approval-note", "#device-approval-back", ".auth-card"]
        .map(selector => { const box = document.querySelector(selector)!.getBoundingClientRect(); return { left: box.left, right: box.right, bottom: box.bottom }; }));
      const card = edges.pop()!;
      // One left edge for the title, lede, facts and note; everything inside the card.
      for (const edge of edges.slice(1, 4)) expect(Math.abs(edge.left - edges[0]!.left)).toBeLessThanOrEqual(0.5);
      for (const edge of edges) {
        expect(edge.left).toBeGreaterThanOrEqual(card.left);
        expect(edge.right).toBeLessThanOrEqual(card.right);
        expect(edge.bottom).toBeLessThanOrEqual(card.bottom);
      }
      await page.screenshot({ path: tracerEvidencePath("JU5J", `join-link-review-${profile.name}-${scheme}.png`), animations: "disabled" });

      // The other states the person can see, for review: a host asking to reconnect, and a refusal.
      const reconnect = await context.newPage();
      await installEngine(reconnect, { name: "home-a-machine-01", ...ANCHOR });
      await mockServer(reconnect, { review: { hostname: "home-a-machine-01" } });
      await reconnect.goto(LINK);
      await expect(reconnect.getByRole("heading", { name: "Reconnect home-a-machine-01" })).toBeVisible();
      await expect(reconnect.getByText(APPROVE_ON_A_DEVICE)).toBeVisible();
      await reconnect.screenshot({ path: tracerEvidencePath("JU5J", `join-link-reconnect-${profile.name}-${scheme}.png`), animations: "disabled" });
      const refused = await context.newPage();
      await installEngine(refused, { name: "home-a-machine-01", operations: ["refuse:remove-first"] });
      await mockServer(refused, { review: { hostname: "home-a-machine-01" } });
      await refused.goto(LINK);
      await expect(refused.getByRole("alert")).toHaveText("Remove home-a-machine-01, then set it up again.");
      await refused.screenshot({ path: tracerEvidencePath("JU5J", `join-link-refused-${profile.name}-${scheme}.png`), animations: "disabled" });
      await context.close();
    });
  }
}
