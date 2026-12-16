// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The join-link page for a host's request (contracts/join-link.md §3, §7, D498, #801), on the preview build.
 *
 * The page's join engine (WebAssembly in production) is replaced by `window.__tracerJoinEngineDouble`, which the
 * preview build alone reads (src/join-engine.ts). That keeps these specs about the page: what it shows before and after
 * the tag check, which refusal it says, how Approve answers an add, new keys or a reconnect and follows the request to
 * the device (D533: the tab approves join links with its admin key), and that the link's secret never reaches the
 * server. The engine's own checks and signatures are tested in crates/infraternal-browser-peer,
 * crates/infraternal-browser-signer and crates/infraternal-roster.
 */
import { expect, test, type Page, type Request } from "playwright/test";
import { expectKeyValueWrapping } from "./helpers/key-value-wrapping";
import { tracerEvidencePath } from "./evidence-path";
import { skipOwnDeviceStep } from "./helpers/owner-setup";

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
  /** The server's status for the roster read (401: the session ended; 403: not allowed), as an AuthError. */
  rosterStatus?: number;
  /** The operation for each roster read in turn; the last one repeats. */
  operations?: string[];
  /** True: `open` waits until the spec sets `window.__joinDoubleOpen = true`. */
  holdOpen?: boolean;
  /** True: `roster` waits until the spec sets `window.__joinDoubleRoster = true`. */
  holdRoster?: boolean;
  /** True: the head's save (`publish`) waits until the spec sets `window.__joinDoublePublish = true`. */
  holdPublish?: boolean;
  /** A refusal from the Approve tap (`not-admin`), or `cancel` for a passkey prompt the person closed. */
  unlockFailure?: string;
  /**
   * True: the tap posts `device-approve-start` and `-finish` like the real one, and a refusal from either becomes the
   * tap's error with its status (the real tap's 401 is "this request expired or was already used").
   */
  unlockPosts?: boolean;
  /** A refusal from the signer: `changed`. */
  answerFailure?: string;
}

/** What the stand-in engine saw. */
interface EngineState {
  opened: number[][];
  secretNow: number[];
  rosterReads: number;
  released: number;
  /** Heads the page kept (saved and cached); a refusal must keep none (#801). */
  published: number;
  freed: number;
  unlocked: string[];
  /** Whether each Approve tap asked the server to record the host as the infraternal agent on your server (#901). */
  ownDeviceFlags: boolean[];
  answered: Array<{ secret: number[]; operation: string; origin: string }>;
  signerFreed: number;
}

/** Install the stand-in engine before the page's code runs. */
async function installEngine(page: Page, config: EngineConfig = {}): Promise<void> {
  await page.addInitScript((config: EngineConfig) => {
    const state = {
      opened: [] as number[][], secret: undefined as Uint8Array | undefined, rosterReads: 0, released: 0, published: 0, freed: 0,
      unlocked: [] as string[], ownDeviceFlags: [] as boolean[], answered: [] as Array<{ secret: number[]; operation: string; origin: string }>, signerFreed: 0,
    };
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
        if (config.holdRoster) {
          while (!(window as { __joinDoubleRoster?: boolean }).__joinDoubleRoster) await new Promise((done) => setTimeout(done, 20));
        }
        if (config.rosterFailure) throw { failure: config.rosterFailure };
        if (config.rosterStatus) throw { status: config.rosterStatus, message: "roster refused" };
        return {
          generation: state.rosterReads,
          publish: async () => {
            state.published += 1;
            if (config.holdPublish) {
              while (!(window as { __joinDoublePublish?: boolean }).__joinDoublePublish) await new Promise((done) => setTimeout(done, 20));
            }
          },
          release: () => { state.released += 1; },
        };
      },
      async unlock(code: string, _signal?: AbortSignal, _deadline?: number, ownDevice?: boolean) {
        state.unlocked.push(code);
        state.ownDeviceFlags.push(ownDevice === true);
        if (config.unlockFailure === "cancel") throw new Error("Passkey approval was cancelled.");
        if (config.unlockFailure) throw { failure: config.unlockFailure };
        if (config.unlockPosts) {
          for (const action of ["device-approve-start", "device-approve-finish"]) {
            const finish = action === "device-approve-finish";
            const response = await fetch(`/auth/${action}`, { method: "POST", body: JSON.stringify({ code, ...(finish && ownDevice ? { own_device: true } : {}) }), headers: { "content-type": "application/json" } });
            if (!response.ok) throw { status: response.status, message: "This request expired or was already used." };
          }
        }
        return {
          answer(secret: Uint8Array, _fields: unknown, roster: { generation: number }, origin: string, operation: string) {
            state.answered.push({ secret: [...secret], operation, origin });
            if (config.answerFailure) throw { failure: config.answerFailure };
            const anchor = operation === "anchor";
            return {
              proposal: anchor ? undefined : new Uint8Array([0xfb, roster.generation]),
              tag: new Uint8Array(32).fill(anchor ? 0xaa : 0xbb),
              pin: new Uint8Array([roster.generation]),
              genesisDigest: new Uint8Array(64).fill(9),
            };
          },
          free() { state.signerFreed += 1; },
        };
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
  statusPrefer: string[];
  approvalStarts: number;
  approvalFinishes: number;
}

/**
 * The server: a signed-in owner and one pending device request with its link fields. `link-propose` answers from
 * `proposes` in turn and `link-status` from `statuses` (the last one repeats; `hold` keeps the status read open until
 * the spec sets `window.__linkStatusGo`).
 */
async function mockServer(page: Page, options: {
  review?: Record<string, unknown>;
  signedIn?: boolean;
  proposes?: ReadonlyArray<Record<string, unknown>>;
  statuses?: ReadonlyArray<Record<string, unknown>>;
  /** A status for `device-approve-start` or `-finish` in place of success (401: the request expired). */
  approveStatus?: { start?: number; finish?: number };
} = {}): Promise<Seen> {
  const seen: Seen = { lines: [], bodies: [], fragments: [], proposals: [], statusReads: 0, statusPrefer: [], approvalStarts: 0, approvalFinishes: 0 };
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
    if (options.approveStatus?.start) return route.fulfill({ status: options.approveStatus.start, json: { error: "expired" } });
    await route.fulfill({ json: { ceremony: "fixture", options: { publicKey: {
      challenge: "AQID", rpId: "localhost", allowCredentials: [], timeout: 30_000, userVerification: "required",
    } } } });
  });
  await page.route("**/auth/device-approve-finish", async route => {
    seen.approvalFinishes += 1;
    if (options.approveStatus?.finish) return route.fulfill({ status: options.approveStatus.finish, json: { error: "expired" } });
    await route.fulfill({ json: { ok: true } });
  });
  const proposes = options.proposes ?? [{ state: "waiting_host", resigns_left: 3 }];
  const statuses = options.statuses ?? [{ state: "committed", resigns_left: 3 }];
  await page.route("**/auth/link-propose", async route => {
    seen.proposals.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({ json: proposes[Math.min(seen.proposals.length, proposes.length) - 1] });
  });
  await page.route("**/auth/link-status", async route => {
    seen.statusReads += 1;
    seen.statusPrefer.push(route.request().headers()["prefer"] ?? "");
    await route.fulfill({ json: statuses[Math.min(seen.statusReads, statuses.length) - 1] });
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

/** The Approve control (D533). Its label names no method (D504). */
const APPROVE = (page: Page) => page.getByRole("button", { name: "Approve", exact: true });
/** The add title for build-01. */
const TITLE = "Add build-01";
/** The note under every join-link review. */
const NOT_EXPECTED = "Did you not expect this request? Close this page. The request ends after 10 minutes.";
/** A device already live and equal in the roster, which the server no longer lets a link trust again (#801 L1 slice c r3). */
const ANCHOR = { operations: ["anchor"] };
/** The way out the page shows for that device, byte for byte the server's own refusal (`ANCHOR_REFUSED_TEXT`, #801 L1 slice c r3), for the server at `origin`. */
const anchorRefused = (origin: string): string =>
  `This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up ${origin} --start-over on it.`;
/** The approver tag the stand-in signer returns, as the page sends it. */
const TAG_APPROVER = Buffer.from(new Uint8Array(32).fill(0xbb)).toString("base64url");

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
  await skipOwnDeviceStep(page);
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

test("only \"Checking…\" shows until the tag passes, then the device it checked", async ({ page }) => {
  await installEngine(page, { holdOpen: true });
  await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("status")).toHaveText("Checking…");
  await expect(page.getByText("build-01")).toHaveCount(0);
  await expect(APPROVE(page)).toHaveCount(0);
  await page.evaluate(() => { (window as { __joinDoubleOpen?: boolean }).__joinDoubleOpen = true; });
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  const facts = page.getByRole("list", { name: "Device to approve" });
  await expect(facts.getByText("System service", { exact: true })).toBeVisible();
  await expect(page.getByText(NOT_EXPECTED)).toBeVisible();
  await expect(APPROVE(page)).toBeEnabled();
});

test("Approve answers an add or new keys and waits for the device", async ({ page }) => {
  for (const [operation, title, lede] of [
    ["add", TITLE, "build-01 asked to join your devices."],
    ["replace", "New keys for build-01", "build-01 asked to use new keys. It keeps its access."],
  ] as const) {
    await installEngine(page, { operations: [operation] });
    const seen = await mockServer(page, { statuses: [{ state: "waiting_host" }, { state: "committed" }] });
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("heading", { name: title })).toBeVisible();
    await expect(page.getByText(lede)).toBeVisible();
    // Showing the request sends nothing; the roster head and the checked request are let go at once.
    expect(seen.proposals).toHaveLength(0);
    let engine = await engineState(page);
    expect(engine.freed).toBe(1);
    expect(engine.released).toBe(engine.rosterReads);
    // The head the review is shown on is kept.
    expect(engine.published).toBe(1);

    await APPROVE(page).click();
    await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();
    await expect(page.getByText("build-01 connects by itself now.")).toBeVisible();
    engine = await engineState(page);
    // One tap for this request; the signer got the link's secret and the operation shown, then let the key go. A
    // change is believed done only once a fresh head shows the device live, which the signer checks as an "anchor".
    expect(engine.unlocked).toEqual([CODE]);
    const origin = new URL(page.url()).origin;
    expect(engine.answered).toEqual([{ secret: SECRET, operation, origin }, { secret: SECRET, operation: "anchor", origin }]);
    expect(engine.signerFreed).toBe(1);
    expect(seen.proposals).toHaveLength(1);
    const body = seen.proposals[0]!;
    expect(body.code).toBe(CODE);
    expect(Object.keys(body).sort()).toEqual(["code", "genesis_digest", "pin", "proposal", "tag_approver"]);
    expect(body.tag_approver).toBe(TAG_APPROVER);
    expect(seen.statusPrefer.every((prefer) => prefer === "wait=10")).toBe(true);
    expect(keyNeverSent(seen)).toBe(true);
    expect(engine.secretNow.every(byte => byte === 0)).toBe(true);
  }
});

test("a commit that says \"rejoined\": true is done for an add, which shows the device back; on new keys it ends (#801 L1 slice c r3c)", async ({ page }) => {
  for (const operation of ["add", "replace"] as const) {
    await installEngine(page, { operations: [operation] });
    const seen = await mockServer(page, { statuses: [{ state: "waiting_host" }, { state: "approved" }, { state: "committed", rejoined: true }] });
    await page.goto("about:blank");
    await page.goto(LINK);
    await APPROVE(page).click();
    const origin = new URL(page.url()).origin;
    if (operation === "add") {
      await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();
      await expect(page.getByText("build-01 is back on your devices.")).toBeVisible();
      await expect(page.getByText("build-01 connects by itself now.")).toHaveCount(0);
      await expect(page.getByRole("alert")).toHaveCount(0);
    } else {
      // The server never says it for new keys: the answer ends before any confirming read.
      await expect(page.getByRole("alert")).toHaveText(ENDED);
      await expect(page.getByText("build-01 is back on your devices.")).toHaveCount(0);
    }
    const engine = await engineState(page);
    // An add is believed only once a fresh head shows the device live; the key and the secret are let go either way.
    expect(engine.answered).toEqual(operation === "add"
      ? [{ secret: SECRET, operation, origin }, { secret: SECRET, operation: "anchor", origin }]
      : [{ secret: SECRET, operation, origin }]);
    expect(engine.signerFreed).toBe(1);
    expect(seen.proposals).toHaveLength(1);
    expect(keyNeverSent(seen)).toBe(true);
    expect(engine.secretNow.every(byte => byte === 0)).toBe(true);
  }
});

test("a device already in the roster gets no Reconnect, only the server's way out, and nothing is asked or sent (#801 L1 slice c r3)", async ({ page }) => {
  await installEngine(page, ANCHOR);
  const seen = await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("alert")).toHaveText(anchorRefused(new URL(page.url()).origin));
  // No control that leads to Devices: removing there can't reach this device (#1008).
  await expect(page.locator("#device-approval-devices")).toHaveCount(0);
  await expect(page.getByRole("link")).toHaveCount(0);
  await expect(APPROVE(page)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: /Reconnect/ })).toHaveCount(0);
  await expect(page.getByText(NOT_EXPECTED)).toHaveCount(0);
  // No passkey tap, no answer signed, nothing proposed; the secret is gone and the checked request let go.
  const engine = await engineState(page);
  expect(engine.unlocked).toEqual([]);
  expect(engine.answered).toEqual([]);
  expect(seen.proposals).toHaveLength(0);
  expect(engine.freed).toBe(1);
  expect(engine.released).toBe(engine.rosterReads);
  // The head that showed the anchor is not kept: this browser's checkpoint and cache stay as they were.
  expect(engine.published).toBe(0);
  expect(engine.secretNow.every(byte => byte === 0)).toBe(true);
  expect(keyNeverSent(seen)).toBe(true);
});

test("a moved roster is signed again on the newer head, and a roster that keeps moving stops", async ({ page }) => {
  const stale = { state: "stale", resigns_left: 3 };
  await installEngine(page);
  let seen = await mockServer(page, { proposes: [stale, stale, { state: "waiting_host" }] });
  await page.goto(LINK);
  await APPROVE(page).click();
  await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();
  expect(seen.proposals.map(body => body.pin)).toEqual(["Ag", "Aw", "BA"]);
  expect((await engineState(page)).unlocked).toHaveLength(1);

  await installEngine(page);
  seen = await mockServer(page, { proposes: [stale] });
  await page.goto("about:blank");
  await page.goto(LINK);
  await APPROVE(page).click();
  await expect(page.getByRole("alert")).toHaveText("Your devices kept changing while you approved. Run infraternal up again on the device.");
  expect(seen.proposals).toHaveLength(4);
  expect((await engineState(page)).signerFreed).toBe(1);
});

test("an approval that can't finish says why; a closed passkey prompt can be tried again", async ({ page }) => {
  for (const [config, server, text] of [
    [{ unlockFailure: "not-admin" }, {}, "Only an admin can add devices."],
    [{ answerFailure: "changed" }, {}, "This request changed while you were approving it. Open the link again."],
    [{}, { statuses: [{ state: "ended", reason: "expired" }] }, "This request ended. Run infraternal up again on the device."],
    [{}, { statuses: [{ state: "ended", reason: "refused" }] }, "build-01 wasn't added. Run infraternal up again on the device."],
    // Slice c ends an anchor-only answer this way. The server's message is never shown, whatever address it names: the
    // page says its own sentence with its own origin (#801).
    [{}, { statuses: [{ state: "ended", reason: "anchor_refused", message: "not shown" }] }, "anchor-refused"],
    [{}, { statuses: [{ state: "ended", reason: "anchor_refused", message: anchorRefused("https://host;echo") }] }, "anchor-refused"],
  ] as const) {
    await installEngine(page, config);
    const seen = await mockServer(page, server);
    await page.goto("about:blank");
    await page.goto(LINK);
    await APPROVE(page).click();
    await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
    await expect(page.getByRole("alert")).toHaveText(text === "anchor-refused" ? anchorRefused(new URL(page.url()).origin) : text);
    expect(keyNeverSent(seen)).toBe(true);
  }

  await installEngine(page, { unlockFailure: "cancel" });
  const seen = await mockServer(page);
  await page.goto("about:blank");
  await page.goto(LINK);
  await APPROVE(page).click();
  await expect(APPROVE(page)).toBeEnabled();
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await APPROVE(page).click();
  expect((await engineState(page)).unlocked).toEqual([CODE, CODE]);
  expect(seen.proposals).toHaveLength(0);
});

/** What the page says when a link's request is over before the device joined. */
const ENDED = "This request ended. Run infraternal up again on the device.";
/** The refusal for a link whose request isn't the device's (tag, offer, or a phone review under a link). */
const MISMATCH = "This link doesn't match the request. Start again on the device.";

test("a server that answers a join link with a phone review gets no approval, and nothing it sent is shown", async ({ page }) => {
  // A genuine link, and a server that says the request is a phone's with an account: that review has nothing to check,
  // so under a link it is refused before anything is drawn, and the link never reaches the engine or a passkey.
  for (const review of [
    { mode: "device", hostname: "hostile-name", account: "hostile_account", link: undefined },
    { mode: "device", hostname: "build-01", account: "fixture_owner" },
  ]) {
    await installEngine(page);
    const seen = await mockServer(page, { review });
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
    await expect(page.getByRole("alert")).toHaveText(MISMATCH);
    await expect(APPROVE(page)).toHaveCount(0);
    await expect(page.getByRole("checkbox")).toHaveCount(0);
    await expect(page.getByText(review.account)).toHaveCount(0);
    await expect(page.getByText(review.hostname)).toHaveCount(0);
    const engine = await engineState(page);
    expect(engine.opened).toHaveLength(0);
    expect(engine.unlocked).toHaveLength(0);
    expect(seen.approvalStarts + seen.approvalFinishes).toBe(0);
    expect(keyNeverSent(seen)).toBe(true);
  }
});

test("a request that expires or is refused during the passkey tap ends the screen, at either step", async ({ page }) => {
  for (const approveStatus of [{ start: 401 }, { finish: 401 }, { start: 403 }, { finish: 403 }]) {
    await installEngine(page, { unlockPosts: true });
    const seen = await mockServer(page, { approveStatus });
    await page.goto("about:blank");
    await page.goto(LINK);
    await APPROVE(page).click();
    // Over, not "try again": no Approve to press, nothing signed or sent.
    await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
    await expect(page.getByRole("alert")).toHaveText(ENDED);
    await expect(APPROVE(page)).toHaveCount(0);
    const engine = await engineState(page);
    expect(engine.unlocked).toEqual([CODE]);
    expect(engine.answered).toHaveLength(0);
    expect(seen.approvalStarts).toBe(1);
    expect(seen.approvalFinishes).toBe(approveStatus.finish ? 1 : 0);
    expect(seen.proposals).toHaveLength(0);
    expect(keyNeverSent(seen)).toBe(true);
  }
});

test("a link's secret lives at most 10 minutes on the page, and not past pagehide", async ({ page }) => {
  // An unattended review ends at the deadline.
  await page.clock.install();
  await installEngine(page);
  await mockServer(page);
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await page.clock.fastForward("09:00");
  await expect(APPROVE(page)).toBeVisible();
  await page.clock.fastForward("01:01");
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(APPROVE(page)).toHaveCount(0);

  // A server that says "waiting" forever doesn't keep the approval alive past the deadline: the loop stops and the
  // signer lets the key go.
  await installEngine(page);
  const seen = await mockServer(page, { statuses: [{ state: "waiting_host", resigns_left: 3 }] });
  await page.goto("about:blank");
  await page.goto(LINK);
  await APPROVE(page).click();
  await expect(page.locator("#device-approval-status")).toHaveText("Waiting for build-01…");
  await page.clock.fastForward("10:01");
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect.poll(async () => (await engineState(page)).signerFreed).toBe(1);
  // The loop was aborted: at most the read already in flight lands afterwards.
  const reads = seen.statusReads;
  // sleep: proves a negative (no status read after the abort); no event marks that nothing came
  await page.waitForTimeout(500);
  expect(seen.statusReads).toBeLessThanOrEqual(reads + 1);

  // The page going away ends it at once.
  await installEngine(page);
  await mockServer(page);
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(APPROVE(page)).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(APPROVE(page)).toHaveCount(0);
});

test("a session that ends under a link's review drops the link: signing in again opens the app, never the code", async ({ page }) => {
  // A real owner on the test double, as in the signed-out spec, so the page can sign in again after its session ends.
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
  await page.locator("#setup-username").fill("join_link_reset");
  await page.locator("#setup-display-name").fill("Join link reset");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await skipOwnDeviceStep(page);
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();

  await installEngine(page);
  const seen = await mockServer(page, { signedIn: false });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  const inspects = (): number => seen.lines.filter(line => new URL(line).pathname === "/auth/device-inspect").length;
  expect(inspects()).toBe(1);

  // The server now says another account is signed in: the page ends its session and shows sign-in.
  await page.route("**/auth/session", route => route.fulfill({ json: {
    user_id: "22222222-2222-4222-8222-222222222222", username: "someone_else", display_name: "Someone else",
    device: "Browser", fresh: Math.floor(Date.now() / 1000),
  } }), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  // The review let its secret go when the session ended.
  expect((await engineState(page)).secretNow.every(byte => byte === 0)).toBe(true);

  // Signing in again opens the app: the code is not asked about again, so no phone review can follow it.
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  await expect(page.getByRole("region", { name: "Console" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toHaveCount(0);
  // The old review ended with the session, timers and listeners too: the page going away later draws nothing over the
  // app (a review still watching would say the request ended).
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  // sleep: proves a negative (nothing drawn after pagehide); no event marks that nothing came
  await page.waitForTimeout(300);
  await expect(page.getByText(ENDED)).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Console" })).toBeVisible();
  expect(inspects()).toBe(1);
  expect(seen.approvalStarts + seen.approvalFinishes).toBe(0);
  expect(keyNeverSent(seen)).toBe(true);
});

test("a link that ends while the page checks its session never reaches the server without its secret", async ({ page }) => {
  // The page reads the link, then waits for the session check. The page is put away during that wait: when the check
  // answers, the code alone must not be asked about (it would read as a phone's request), and the page says to open
  // the link again.
  await installEngine(page);
  const seen = await mockServer(page);
  let answer!: () => void;
  const answered = new Promise<void>((done) => { answer = done; });
  await page.route("**/auth/session", async (route) => {
    await answered;
    await route.fulfill({ json: {
      user_id: "11111111-1111-4111-8111-111111111111", username: "fixture_owner", display_name: "Fixture owner",
      device: "Browser", fresh: Math.floor(Date.now() / 1000),
    } });
  });
  await page.goto(LINK);
  await expect.poll(() => seen.lines.some((line) => new URL(line).pathname === "/auth/session")).toBe(true);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  answer();
  await expect(page.getByRole("alert")).toHaveText("This page was closed while the link was open. Open the link again from the device.");
  expect(seen.lines.some((line) => new URL(line).pathname === "/auth/device-inspect")).toBe(false);
  expect((await engineState(page)).opened).toHaveLength(0);
  expect(keyNeverSent(seen)).toBe(true);
});

// A host's link (its owner ends it) and a phone's link (no secret, so only the session check stops it).
for (const [who, link, review] of [
  ["a host's link", LINK, undefined],
  ["a phone's link", `/#join=${CODE}`, { mode: "device", account: "fixture_owner", link: undefined }],
] as const) {
test(`a session that ends while the approval screen loads draws nothing over sign-in, ${who}`, async ({ page }) => {
  await installEngine(page);
  const seen = await mockServer(page, review ? { review } : {});
  let load!: () => void;
  const loaded = new Promise<void>((done) => { load = done; });
  let held = false;
  // Chunk names are hashes, so the screen's chunk is the one that carries its words; only that one waits.
  await page.route(/\/chunk-[a-z0-9]+\.js$/, async (route) => {
    const response = await route.fetch();
    const body = await response.text();
    if (body.includes("Did you not expect this request?")) {
      held = true;
      await loaded;
    }
    await route.fulfill({ response, body });
  });
  await page.goto(link);
  await expect.poll(() => held).toBe(true);
  // Another account answers the next session check: the page ends its session and shows sign-in.
  await page.route("**/auth/session", (route) => route.fulfill({ json: {
    user_id: "22222222-2222-4222-8222-222222222222", username: "someone_else", display_name: "Someone else",
    device: "Browser", fresh: Math.floor(Date.now() / 1000),
  } }));
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  load();
  // sleep: proves a negative (the ended review stays quiet after the load); no event marks that nothing came
  await page.waitForTimeout(500);
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  // Only sign-in's own sentence: no approval, no "request ended" drawn over it.
  await expect(page.getByRole("alert")).toHaveText("Your sign-in changed. Sign in again to continue.");
  expect(seen.lines.some((line) => new URL(line).pathname === "/auth/device-inspect")).toBe(false);
  expect((await engineState(page)).opened).toHaveLength(0);
});
}

test("a server that refuses the inspect or the roster with 401 or 403 ends the request, through one end path", async ({ page }) => {
  // The inspect refused: no "generic error", the request ended.
  for (const status of [401, 403]) {
    await installEngine(page);
    const seen = await mockServer(page);
    await page.route("**/auth/device-inspect", (route) => route.fulfill({ status, json: { error: "gone" } }));
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("alert")).toHaveText(ENDED);
    await expect(APPROVE(page)).toHaveCount(0);
    expect((await engineState(page)).opened).toHaveLength(0);
    expect(keyNeverSent(seen)).toBe(true);
  }
  // The roster read refused while the review checks the link: the same end, not "your roster didn't pass".
  for (const rosterStatus of [401, 403]) {
    await installEngine(page, { rosterStatus });
    const seen = await mockServer(page);
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("alert")).toHaveText(ENDED);
    await expect(APPROVE(page)).toHaveCount(0);
    expect(seen.approvalStarts).toBe(0);
  }
});

test("Approve past the deadline ends the request even when no timer ran", async ({ page }) => {
  // A frozen page or a sleeping phone runs no timer: the clock moves past the deadline with none fired, and the tap
  // itself must see it.
  await page.clock.install();
  await installEngine(page);
  const seen = await mockServer(page);
  await page.goto(LINK);
  await expect(APPROVE(page)).toBeVisible();
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  await APPROVE(page).click();
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  expect((await engineState(page)).unlocked).toHaveLength(0);
  expect(seen.approvalStarts).toBe(0);
});

test("a link check that answers after the deadline, with no timer run, is not used", async ({ page }) => {
  await page.clock.install();
  await installEngine(page, { holdOpen: true });
  await mockServer(page);
  await page.goto(LINK);
  await expect.poll(async () => (await engineState(page)).opened.length).toBe(1);
  // The page sleeps past the deadline with every timer held, then the check answers.
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  await page.evaluate(() => { (window as { __joinDoubleOpen?: boolean }).__joinDoubleOpen = true; });
  await page.clock.runFor(100);
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(APPROVE(page)).toHaveCount(0);
  expect((await engineState(page)).rosterReads).toBe(0);
});

test("a roster read that answers after the deadline, with no timer run, is not used", async ({ page }) => {
  await page.clock.install();
  await installEngine(page, { holdRoster: true });
  await mockServer(page);
  await page.goto(LINK);
  await expect.poll(async () => (await engineState(page)).rosterReads).toBe(1);
  // The page freezes with the roster read in flight; only the wall clock moves on, then the read answers.
  await page.clock.pauseAt(Date.now() + 1000);
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  await page.evaluate(() => { (window as { __joinDoubleRoster?: boolean }).__joinDoubleRoster = true; });
  await page.clock.runFor(100);
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(APPROVE(page)).toHaveCount(0);
  // The head that came back late is let go, not kept.
  expect((await engineState(page)).released).toBe(1);
});

test("a head whose save finishes after the deadline, with no timer run, shows no Approve", async ({ page }) => {
  await page.clock.install();
  await installEngine(page, { holdPublish: true });
  await mockServer(page);
  await page.goto(LINK);
  await expect.poll(async () => (await engineState(page)).published).toBe(1);
  // The page freezes with the save in flight; only the wall clock moves on, then the save finishes.
  await page.clock.pauseAt(Date.now() + 1000);
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  await page.evaluate(() => { (window as { __joinDoublePublish?: boolean }).__joinDoublePublish = true; });
  await page.clock.runFor(100);
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(APPROVE(page)).toHaveCount(0);
  expect((await engineState(page)).released).toBe(1);
});

/** How many times the page asked the server to inspect the request. */
const inspections = (seen: Seen): number => seen.lines.filter((line) => new URL(line).pathname === "/auth/device-inspect").length;

test("a link check that answers late, even with a review the link can't use, ends the request", async ({ page }) => {
  await page.clock.install();
  await installEngine(page);
  const seen = await mockServer(page);
  let answer: () => void = () => {};
  const answered = new Promise<void>((resolve) => { answer = resolve; });
  // A phone's review would be refused for a link with its own sentence; arriving late, it must not be read at all.
  await page.route("**/auth/device-inspect", async (route) => {
    await answered;
    await route.fulfill({ json: { kind: "join_machine", mode: "device", hostname: "iphone", key_fingerprint: FINGERPRINT, account: "fixture_owner" } });
  });
  await page.goto(LINK);
  await expect.poll(() => inspections(seen)).toBe(1);
  // The page freezes with the check in flight: no timer runs from here, only the wall clock moves on.
  await page.clock.pauseAt(Date.now() + 1000);
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  answer();
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  expect((await engineState(page)).opened).toHaveLength(0);
});

test("a busy server's retry that comes due after the deadline asks nothing more and ends the request", async ({ page }) => {
  await page.clock.install();
  await installEngine(page);
  const seen = await mockServer(page);
  await page.route("**/auth/device-inspect", (route) => route.fulfill({ status: 429, headers: { "Retry-After": "5" }, json: { error: "busy" } }));
  await page.goto(LINK);
  await expect(page.getByRole("timer")).toBeVisible();
  // The page sleeps past the deadline with every timer held; then only the retry's own timer runs.
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  await page.clock.runFor(6_000);
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  expect(inspections(seen)).toBe(1);
  expect((await engineState(page)).opened).toHaveLength(0);
});

test("a busy answer that lands after the deadline starts no countdown and ends the request", async ({ page }) => {
  await page.clock.install();
  await installEngine(page);
  const seen = await mockServer(page);
  let answer: () => void = () => {};
  const answered = new Promise<void>((resolve) => { answer = resolve; });
  await page.route("**/auth/device-inspect", async (route) => {
    await answered;
    await route.fulfill({ status: 429, headers: { "Retry-After": "5" }, json: { error: "busy" } });
  });
  await page.goto(LINK);
  await expect.poll(() => inspections(seen)).toBe(1);
  // The page freezes with the check in flight: no timer runs from here, only the wall clock moves on.
  await page.clock.pauseAt(Date.now() + 1000);
  await page.clock.setSystemTime(Date.now() + 11 * 60 * 1000);
  answer();
  await expect(page.getByRole("alert")).toHaveText(ENDED);
  await expect(page.getByRole("timer")).toHaveCount(0);
});

test("a link whose key is all zero is refused before any request", async ({ page }) => {
  // Thirty-two zero bytes are no secret: anyone can tag under them, and a wiped copy looks the same.
  await installEngine(page);
  const seen = await mockServer(page);
  await page.goto(`/#join=${CODE}&k=${"A".repeat(43)}`);
  await expect(page.getByRole("alert")).toHaveText("This link is incomplete. Copy or scan it again from the device.");
  await expect(APPROVE(page)).toHaveCount(0);
  expect(seen.lines.some(line => new URL(line).pathname === "/auth/device-inspect")).toBe(false);
  expect((await engineState(page)).opened).toHaveLength(0);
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
    "refuse:host-limit": "You can't add more devices. Remove one, then try again.",
    "refuse:key-history-full": "Too many device keys have been replaced here to add more.",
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

test("a key replacement shows how the device runs", async ({ page }) => {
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

test("the longest device name wraps inside the card", async ({ page }) => {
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

test("a device request without a join link can't be approved here", async ({ page }) => {
  await installEngine(page);
  const seen = await mockServer(page, { review: { link: null } });
  await page.goto(LINK);
  await expect(page.getByRole("alert")).toHaveText("Scan the code on the device's screen to approve.");
  await expect(APPROVE(page)).toHaveCount(0);
  // The secret was dropped without reaching any engine.
  expect((await engineState(page)).opened).toEqual([]);
  expect(seen.approvalStarts).toBe(0);
});

test("a link without its key opens no approval for a device request that has one", async ({ page }) => {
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
      await expect(APPROVE(page)).toBeVisible();
      const edges = await page.evaluate(() => ["#device-approval-title", "#device-approval-lede", ".device-approval-kv", ".device-approval-note", "#device-approval-approve", "#device-approval-back", ".auth-card"]
        .map(selector => { const box = document.querySelector(selector)!.getBoundingClientRect(); return { left: box.left, right: box.right, bottom: box.bottom }; }));
      const card = edges.pop()!;
      // One left edge for the title, lede, facts and note; everything inside the card.
      for (const edge of edges.slice(1, 5)) expect(Math.abs(edge.left - edges[0]!.left)).toBeLessThanOrEqual(0.5);
      for (const edge of edges) {
        expect(edge.left).toBeGreaterThanOrEqual(card.left);
        expect(edge.right).toBeLessThanOrEqual(card.right);
        expect(edge.bottom).toBeLessThanOrEqual(card.bottom);
      }
      await page.screenshot({ path: tracerEvidencePath("JL1-APPROVE", `join-link-review-${profile.name}-${scheme}.png`), animations: "disabled" });

      // The other states the person can see, for review: waiting for the device, done, a device already in the
      // roster, and a refusal.
      const waiting = await context.newPage();
      await installEngine(waiting, { name: "home-a-machine-01" });
      await mockServer(waiting, { review: { hostname: "home-a-machine-01" }, statuses: [{ state: "waiting_host" }] });
      await waiting.route("**/auth/link-status", () => { /* held: the device has not answered yet */ });
      await waiting.goto(LINK);
      await APPROVE(waiting).click();
      await expect(waiting.getByRole("status").filter({ hasText: "Waiting for home-a-machine-01…" })).toBeVisible();
      // The status row is open, not a zero-height row holding the text.
      await expect.poll(() => waiting.locator("#device-approval-status").evaluate(node => node.closest(".auth-note")!.getBoundingClientRect().height)).toBeGreaterThan(10);
      await waiting.screenshot({ path: tracerEvidencePath("JL1-APPROVE", `join-link-waiting-${profile.name}-${scheme}.png`), animations: "disabled" });
      await waiting.close();
      const approved = await context.newPage();
      await installEngine(approved, { name: "home-a-machine-01" });
      await mockServer(approved, { review: { hostname: "home-a-machine-01" } });
      await approved.goto(LINK);
      await APPROVE(approved).click();
      await expect(approved.getByRole("heading", { name: "Device approved" })).toBeVisible();
      await approved.screenshot({ path: tracerEvidencePath("JL1-APPROVE", `join-link-approved-${profile.name}-${scheme}.png`), animations: "disabled" });
      const inRoster = await context.newPage();
      await installEngine(inRoster, { name: "home-a-machine-01", ...ANCHOR });
      await mockServer(inRoster, { review: { hostname: "home-a-machine-01" } });
      await inRoster.goto(LINK);
      await expect(inRoster.getByRole("alert")).toHaveText(anchorRefused(new URL(inRoster.url()).origin));
      await expect(APPROVE(inRoster)).toHaveCount(0);
      await inRoster.screenshot({ path: tracerEvidencePath("JL1-APPROVE", `join-link-anchor-refused-${profile.name}-${scheme}.png`), animations: "disabled" });
      const refused = await context.newPage();
      await installEngine(refused, { name: "home-a-machine-01", operations: ["refuse:remove-first"] });
      await mockServer(refused, { review: { hostname: "home-a-machine-01" } });
      await refused.goto(LINK);
      await expect(refused.getByRole("alert")).toHaveText("Remove home-a-machine-01, then set it up again.");
      await refused.screenshot({ path: tracerEvidencePath("JL1-APPROVE", `join-link-refused-${profile.name}-${scheme}.png`), animations: "disabled" });
      await context.close();
    });
  }
}


test("the infraternal-agent-on-your-server choice shows only to the owner on a new-device join and sends own_device: true", async ({ page }) => {
  await installEngine(page, { unlockPosts: true });
  // The server shows a commit the owner asked the mark for only with the mark written (#1106).
  await mockServer(page, { review: { owner: true }, statuses: [{ state: "committed", server_agent_marked: true, resigns_left: 3 }] });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  const choice = page.getByRole("checkbox", { name: "This is the infraternal agent on your server" });
  await expect(choice).toBeVisible();
  await expect(choice).not.toBeChecked();
  await page.getByText("This is the infraternal agent on your server").click();
  await expect(choice).toBeChecked();
  await APPROVE(page).click();
  await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();
  expect((await engineState(page)).ownDeviceFlags).toEqual([true]);
});

test("the owner's choice refused by the server shows that the device wasn't added (#1106)", async ({ page }) => {
  await installEngine(page, { unlockPosts: true });
  await mockServer(page, { review: { owner: true }, statuses: [{ state: "waiting_host", resigns_left: 3 }, { state: "ended", reason: "server_agent_unmarked", resigns_left: 3 }] });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await page.getByText("This is the infraternal agent on your server").click();
  await APPROVE(page).click();
  await expect(page.getByRole("alert")).toHaveText("build-01 wasn't added, because it couldn't be made the infraternal agent on your server. Run infraternal up again on the device to try again.");
  await expect(page.getByRole("heading", { name: "Device approved" })).toHaveCount(0);
  expect((await engineState(page)).ownDeviceFlags).toEqual([true]);
  await page.screenshot({ path: tracerEvidencePath("L1106", "join-link-unmarked-desktop.png"), animations: "disabled" });
});

test("a non-owner and a key replacement offer no infraternal-agent-on-your-server choice", async ({ page }) => {
  await installEngine(page);
  await mockServer(page, { review: { owner: false } });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "This is the infraternal agent on your server" })).toHaveCount(0);

  await installEngine(page, { operations: ["replace"] });
  await mockServer(page, { review: { owner: true } });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "New keys for build-01" })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "This is the infraternal agent on your server" })).toHaveCount(0);
});
