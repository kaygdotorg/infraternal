// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's last step, "Add your server's computer" (#901 G4, paper r4 §6.6 and §7.2, D512, D533), on the preview build.
 *
 * The owner sets up the test double with a virtual passkey, then lands on the step. The join engine (WebAssembly in
 * production) is the preview's stand-in, `window.__tracerJoinEngineDouble`, so these specs are about the page: the step
 * asks the server nothing, takes only an exact link for this page, hands it to the approval screen, and comes back to
 * ask for a fresh link when the request expired. The engine's tag check against a swapped offer runs for real in
 * `src/own-device-step.test.ts`.
 *
 * Screenshots go to the evidence folder (`INFRATERNAL_EVIDENCE_DIR`), under `JSD1-WEB/`.
 */
import { expect, test, type Page } from "playwright/test";
import { reachOwnDeviceStep } from "./helpers/owner-setup";
import { tracerEvidencePath } from "./evidence-path";
import { expectSetupStep } from "./helpers/setup-steps";

/** The request's user code. */
const CODE = "AbCdEfGhIjKlMnOp";
/** The link's secret as `k` carries it: 43 canonical base64url characters. */
const KEY = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
/** The fragment of the join link the server's computer printed. */
const FRAGMENT = `#join=${CODE}&k=${KEY}`;
/** The name the server's computer sent in its offer. */
const DEVICE = "atlas";
/** Unpadded base64url of `length` bytes of `fill`. */
const b64 = (length: number, fill: number): string => Buffer.from(new Uint8Array(length).fill(fill)).toString("base64url");
/** The start fields of the request, as the server returns them. */
const LINK_FIELDS = { offer: b64(90, 1), identity_key: b64(1984, 2), tag_machine: b64(32, 3) };
/** A key fingerprint in the review's shape. */
const FINGERPRINT = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde";
/** The step's title. */
const TITLE = "Add your server's computer";
/** Under the field when the text is not a join link for this page. */
const NOT_A_LINK = "That isn't a join link for this server. Copy it again from your terminal.";
/** The expired-link notice. */
const EXPIRED = "That link expired. Run infraternal up again on your server's computer for a new link, then open or paste it here.";
/** Slice b's refusal of a request its link doesn't vouch for (`JOIN_LINK_MISMATCH`). */
const MISMATCH = "This link doesn't match the request. Start again on the device.";
/** The dead end when the link could not be taken out of the address bar. */
const NOT_CLEARED = "Couldn't clear this link from the address bar. Close this page and open the link again.";
/** The phishing note. */
const NOTE = "Only add a device you're setting up right now.";
/** What the page says when the server refused the device as the infraternal agent on your server (#1106). */
const UNMARKED = `${DEVICE} wasn't added, because it couldn't be made the infraternal agent on your server. Run infraternal up again on the device to try again.`;

/** How the stand-in engine answers: `mismatch` refuses the link as the real tag check would. */
interface EngineConfig { openFailure?: string }

/** Install the stand-in engine before the page's code runs; it names the device {@link DEVICE} once its link checks. */
async function installEngine(page: Page, config: EngineConfig = {}): Promise<void> {
  await page.addInitScript(({ config, device }) => {
    const state = { opened: 0, answered: 0 };
    Object.defineProperty(window, "__joinDoubleState", { configurable: true, get: () => ({ ...state }) });
    (window as unknown as { __tracerJoinEngineDouble: unknown }).__tracerJoinEngineDouble = {
      async open(secret: Uint8Array) {
        state.opened += 1;
        secret.fill(0);
        if (config.openFailure) throw { failure: config.openFailure };
        return { name: device, mode: "system", uid: undefined, inMesh: true, operation: () => "add", free: () => undefined };
      },
      async roster() { return { generation: 1, release: () => undefined }; },
      async unlock(code: string, _signal?: AbortSignal, _deadline?: number, ownDevice?: boolean) {
        const response = await fetch("/auth/device-approve-finish", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code, ceremony: "fixture", proof: {}, ...(ownDevice ? { own_device: true } : {}) }),
        });
        if (!response.ok) throw { status: response.status, message: "This request expired or was already used." };
        return {
          answer() {
            state.answered += 1;
            return { proposal: new Uint8Array([1]), tag: new Uint8Array(32), pin: new Uint8Array([1]), genesisDigest: new Uint8Array(64) };
          },
          free() {},
        };
      },
    };
  }, { config, device: DEVICE });
}

/** What the page asked the server for, by path, from the moment the step showed. */
function watchAuth(page: Page): string[] {
  const paths: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/auth/")) paths.push(path);
  });
  return paths;
}

/** The `/auth/device-approve-finish` bodies each page sent, in order. */
const approvalFinishes = new WeakMap<Page, Array<Record<string, unknown>>>();

/**
 * The server's side of the request: its review (or `inspectStatus` to refuse it), the approval finish body, and
 * `link-status` answering `status` once the answer is sent.
 */
async function joinRoutes(page: Page, options: { review?: Record<string, unknown>; inspectStatus?: number; status?: Record<string, unknown> } = {}): Promise<void> {
  const finishes: Array<Record<string, unknown>> = [];
  approvalFinishes.set(page, finishes);
  await page.route("**/auth/device-inspect", (route) => options.inspectStatus
    ? route.fulfill({ status: options.inspectStatus, json: { error: "expired" } })
    : route.fulfill({ json: { kind: "join_machine", hostname: DEVICE, mode: "system", key_fingerprint: FINGERPRINT, link: LINK_FIELDS, ...options.review } }));
  await page.route("**/auth/device-approve-finish", async (route) => {
    finishes.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({ json: { ok: true } });
  });
  await page.route("**/auth/link-propose", (route) => route.fulfill({ json: { state: "waiting_host", resigns_left: 3 } }));
  // The setup step always asks for the infraternal agent on your server, and the server shows a commit for it only
  // with the mark written (#1106), so the default commit carries it.
  await page.route("**/auth/link-status", (route) => route.fulfill({ json: options.status ?? { state: "committed", server_agent_marked: true, resigns_left: 3 } }));
}

/** Set the owner up on a fresh test double with a virtual passkey and stop on the step. */
async function setUpToStep(page: Page): Promise<void> {
  await setUpToOpen(page);
  await reachOwnDeviceStep(page);
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
}

/** Runs a first-time setup up to the recovery key's checkbox, so the next press, "Open infraternal", leads to the step. */
async function setUpToOpen(page: Page): Promise<void> {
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
  await page.locator("#setup-username").fill("own_device_test");
  await page.locator("#setup-display-name").fill("Own device test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
}

/** Makes the server say another account is signed in, once, and nudges the page to look: it ends its session. */
async function switchAccount(page: Page): Promise<void> {
  await page.route("**/auth/session", (route) => route.fulfill({ json: {
    user_id: "22222222-2222-4222-8222-222222222222", username: "someone_else", display_name: "Someone else",
    device: "Browser", fresh: Math.floor(Date.now() / 1000),
  } }), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
}

/** Lets the page run what a just-served chunk resolved: its continuation runs within the next frames. */
const settle = (page: Page) => page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));

/** The step's field. */
const field = (page: Page) => page.getByLabel("Join link");
/** The step's "Add it" button. */
const addIt = (page: Page) => page.getByRole("button", { name: "Add it" });
/**
 * The space between the bottom of `above` and the top of the step's note, in CSS pixels. The card rises in
 * (`auth-card-in`, 240 ms from scale 0.99 and 0.5rem lower), so this waits for every animation in the card to end, then
 * reads both boxes in one evaluation, from the same frame.
 */
const noteGap = async (page: Page, above: string): Promise<number> => {
  const card = page.locator(".auth-card");
  await card.evaluate((element) => Promise.all(element.getAnimations({ subtree: true }).map((animation) => animation.finished.catch(() => undefined))));
  return await card.evaluate((element, selector) => {
    const note = element.querySelector("#own-device-note")!.getBoundingClientRect();
    const box = element.querySelector(selector)!.getBoundingClientRect();
    return note.top - box.bottom;
  }, above);
};

test("the step asks the server nothing and takes only an exact join link for this page", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const asked = watchAuth(page);
  await expect(page.getByText(NOTE)).toBeVisible();
  await expect(addIt(page)).toBeDisabled();
  // The note keeps a 6 px step under the field, and under the error that replaces it, never sitting on an edge (#1059).
  await expect(noteGap(page, "#own-device-link")).resolves.toBeGreaterThanOrEqual(6 - 0.5);
  const origin = new URL(page.url()).origin;
  for (const wrong of [
    `${origin}/join${FRAGMENT}`,
    `https://other.example.org/${FRAGMENT}`,
    `${origin}/?x=1${FRAGMENT}`,
    `${origin}/#join=${CODE}&k=${KEY.slice(1)}`,
    "infraternal up",
  ]) {
    await field(page).fill(wrong);
    await expect(page.getByRole("alert")).toHaveText(NOT_A_LINK);
    await expect(addIt(page)).toBeDisabled();
    await expect(noteGap(page, "#own-device-link-error")).resolves.toBeGreaterThanOrEqual(6 - 0.5);
  }
  // Whitespace around a link is no exact link either (contract §3, review P3).
  await field(page).fill(`  ${origin}/${FRAGMENT} `);
  await expect(page.getByRole("alert")).toHaveText(NOT_A_LINK);
  await expect(addIt(page)).toBeDisabled();
  await field(page).fill("");
  await expect(page.getByRole("alert")).toBeHidden();
  await field(page).fill(`${origin}/${FRAGMENT}`);
  await expect(addIt(page)).toBeEnabled();
  // Nothing went to the server while the person looked at the step and typed: no review, no list of waiting joins.
  expect(asked).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a pasted link goes to the approval screen, and an approved device ends setup with its name", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await expectSetupStep(page, 6);
  await joinRoutes(page);
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toBeVisible();
  // Setup's approval is still its last step (#1105).
  await expectSetupStep(page, 6);
  // The field's text is gone with the step; the approval still needs its own passkey tap.
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("heading", { name: `${DEVICE} is a device now` })).toBeVisible();
  // All six steps are done, and the card says no "step N of 6" (#1105).
  await expectSetupStep(page, 7);
  // The setup approval carries own_device:true so the server records the infraternal agent on your server (#901).
  expect(approvalFinishes.get(page)?.at(-1)).toMatchObject({ code: CODE, own_device: true });
  // A fresh device's commit carries no "rejoined", so the card never says it is back.
  await expect(page.getByRole("heading", { name: `${DEVICE} is back on your devices` })).toHaveCount(0);
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
});

test("a device that was already yours and comes back ends setup saying it is back (#801 L1 slice c)", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  // The server's commit says "rejoined": it already had a row for the device, which only came back (slice c r3c).
  await joinRoutes(page, { status: { state: "committed", rejoined: true, server_agent_marked: true, resigns_left: 3 } });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("heading", { name: `${DEVICE} is back on your devices` })).toBeVisible();
  await expect(page.getByRole("heading", { name: `${DEVICE} is a device now` })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Device back" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-back-desktop.png"), animations: "disabled" });
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
});

test("a device the server refused as the infraternal agent on your server is not added, and leads back to the step (#1106)", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page, { status: { state: "ended", reason: "server_agent_unmarked", resigns_left: 3 } });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(UNMARKED);
  // Nothing says the device was added: no success card, no old "added, but not as" note.
  await expect(page.getByRole("heading", { name: `${DEVICE} is a device now` })).toHaveCount(0);
  await expect(page.getByText("added, but not as")).toHaveCount(0);
  await page.screenshot({ path: tracerEvidencePath("L1106", "own-device-unmarked-desktop.png"), animations: "disabled" });
  await page.getByRole("button", { name: "Back to infraternal" }).click();
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
});

test("a commit without the written mark is a refusal, never \"a device now\" (#1106)", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page, { status: { state: "committed", resigns_left: 3 } });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(UNMARKED);
  await expect(page.getByRole("heading", { name: `${DEVICE} is a device now` })).toHaveCount(0);
});

test("a link whose offer doesn't check names nothing and leads back to the step", async ({ page }) => {
  await installEngine(page, { openFailure: "mismatch" });
  await setUpToStep(page);
  // The server's review names a device of its choosing; the page must not show it.
  await joinRoutes(page, { review: { hostname: "not-yours-01" } });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await expect(page.getByRole("alert")).toHaveText(MISMATCH);
  await expect(page.getByText("not-yours-01")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  // The error card is still setup's last step: the row stays on 6 of 6 (#1105 review).
  await expectSetupStep(page, 6);
  await page.getByRole("button", { name: "Back to infraternal" }).click();
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
});

test("an expired link brings the step back, asking for a fresh link from the terminal (review P2-4)", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const origin = new URL(page.url()).origin;
  // Expired before the review: the server no longer knows the code.
  await joinRoutes(page, { inspectStatus: 401 });
  await field(page).fill(`${origin}/${FRAGMENT}`);
  await addIt(page).click();
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
  await expect(field(page)).toHaveValue("");
  // Expired while the approval waited for the device.
  await page.unroute("**/auth/device-inspect");
  await page.unroute("**/auth/link-status");
  await joinRoutes(page, { status: { state: "ended", reason: "expired" } });
  await field(page).fill(`${origin}/${FRAGMENT}`);
  await addIt(page).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
});

test("a link opened in this tab is taken like a pasted one, and the address bar is cleared", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page);
  // A fragment change stays in this page only when the rest of the address is the same, which is `<origin>/` in the
  // product; the double's page carries `?mock=1`, so the spec first puts the bare origin in the address bar.
  await page.evaluate((fragment) => { history.replaceState(history.state, "", "/"); location.hash = fragment; }, FRAGMENT);
  await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toBeVisible();
  expect(new URL(page.url()).hash).toBe("");
});

test("a link that can't be cleared from the address bar ends at a dead end that holds nothing (review P2-3)", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const asked = watchAuth(page);
  await page.evaluate((fragment) => {
    history.replaceState(history.state, "", "/");
    // A browser that refuses to replace the address, as a sandboxed or locked-down page can.
    (window as unknown as { realReplaceState: History["replaceState"] }).realReplaceState = history.replaceState;
    history.replaceState = () => { throw new DOMException("refused", "SecurityError"); };
    location.hash = fragment;
  }, FRAGMENT);
  await expect(page.getByRole("alert")).toHaveText(NOT_CLEARED);
  // Nothing to go on with: no field, no "Add it", no "Not now", and the request was never looked at.
  await expect(field(page)).toHaveCount(0);
  await expect(addIt(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Not now" })).toHaveCount(0);
  expect(new URL(page.url()).hash).toBe(FRAGMENT);
  expect(asked).toEqual([]);
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-not-cleared-desktop.png"), animations: "disabled" });
  // The stopped card owns no later link (#801): once the address can be changed again, a link opened in this
  // tab is taken out by the page, not left for a card that no longer listens.
  await page.evaluate((fragment) => {
    history.replaceState = (window as unknown as { realReplaceState: History["replaceState"] }).realReplaceState;
    location.hash = `${fragment}&again`;
  }, FRAGMENT);
  await expect.poll(() => new URL(page.url()).hash).toBe("");
  expect(page.url()).not.toContain(KEY);
  await expect(page.getByRole("alert")).toHaveText(NOT_CLEARED);
  expect(asked).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a link put away while the approval screen still loads is zeroed, and the step asks for a fresh one", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const asked = watchAuth(page);
  // Hold the approval screen's code on its way in, so the hand-over waits the way a slow connection makes it wait.
  let release!: () => void;
  const released = new Promise<void>((done) => { release = done; });
  const held: string[] = [];
  await page.route(/\/chunk-[^/]+\.js$/, async (route) => {
    held.push(route.request().url());
    await released;
    await route.continue();
  });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await expect.poll(() => held.length).toBeGreaterThan(0);
  // The page is put away during the wait (another tab, a closed laptop, the back-forward cache).
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  release();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
  // The secret never reached the engine and the request was never looked at.
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
  expect(asked).toEqual([]);
});

test("a session that ends while the approval screen still loads takes the link with it and draws nothing over sign-in", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const asked = watchAuth(page);
  let release!: () => void;
  const released = new Promise<void>((done) => { release = done; });
  const held: string[] = [];
  await page.route(/\/chunk-[^/]+\.js$/, async (route) => {
    held.push(route.request().url());
    await released;
    await route.continue();
  });
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await addIt(page).click();
  await expect.poll(() => held.length).toBeGreaterThan(0);
  // The server now says another account is signed in: the page ends its session and shows sign-in.
  await switchAccount(page);
  const served = page.waitForResponse((response) => held.includes(response.url()));
  release();
  await served;
  await settle(page);
  // The hand-over that woke up late finds its link ended: no approval, no step, and the sign-in card stays.
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
  expect(asked.filter((path) => path === "/auth/device-inspect")).toEqual([]);
});

test("a pasted link left in the field is gone once the page is put away", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await expect(addIt(page)).toBeEnabled();
  await page.evaluate(() => {
    dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
    dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  await expect(field(page)).toHaveValue("");
  await expect(addIt(page)).toBeDisabled();
});

test("a pasted link lives ten minutes from when it was pasted, not from the press", async ({ page }) => {
  await page.clock.install();
  await installEngine(page);
  await setUpToStep(page);
  const link = `${new URL(page.url()).origin}/${FRAGMENT}`;
  // Left in the field: ten minutes later it is gone and the step asks for a fresh one.
  await field(page).fill(link);
  await page.clock.fastForward("10:01");
  await expect(field(page)).toHaveValue("");
  await expect(addIt(page)).toBeDisabled();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
  // Pressed late: the approval screen counts from the paste, so the review ends one minute after the press.
  await joinRoutes(page);
  await field(page).fill(link);
  await page.clock.fastForward("09:00");
  await addIt(page).click();
  await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toBeVisible();
  await page.clock.fastForward("01:01");
  await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
});

test("editing a pasted link gives it no fresh ten minutes", async ({ page }) => {
  await page.clock.install();
  await installEngine(page);
  await setUpToStep(page);
  const link = `${new URL(page.url()).origin}/${FRAGMENT}`;
  await field(page).fill(link);
  await page.clock.fastForward("06:00");
  // A space added and taken away again: the same link, with the same secret, the whole time.
  await field(page).fill(`${link} `);
  await expect(page.getByRole("alert")).toHaveText(NOT_A_LINK);
  await field(page).fill(link);
  await expect(addIt(page)).toBeEnabled();
  // Ten minutes after the first paste it is gone, as if nobody had touched it.
  await page.clock.fastForward("04:01");
  await expect(field(page)).toHaveValue("");
  await expect(addIt(page)).toBeDisabled();
  await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
});

test("a fragment opened in this tab that isn't an exact link is cleared and refused, whatever its form", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  const asked = watchAuth(page);
  for (const fragment of [
    `#%6aoin=${CODE}&%6b=${KEY}`,
    "#?join=abcdefghijklmnop&extra=x",
    `#join=${CODE}&?k=${KEY}`,
    // Encoded twice, `;` as the separator, and full-width letters (#801).
    `#%256aoin=${CODE}&%256b=${KEY}`,
    `#x=y;join=${CODE};k=${KEY}`,
    `#\uff2a\uff2f\uff29\uff2e=${CODE}&\uff4b=${KEY}`,
    // Full-width `％`, an invalid byte beside a valid name, and a fragment too long to decode (#801).
    `#\uff056aoin=${CODE}&\uff056b=${KEY}`,
    `#%FF%EF%BD%8B=${KEY}`,
    // Combining accents, and a full-width `％` with a combining dot (#801).
    `#jo%69n%CC%81=${CODE}&%6b%CC%81=${KEY}`,
    `#join=${CODE}&%EF%BC%856b%CC%87=${KEY}`,
    `#x=${KEY}&pad=${"a".repeat(4096)}`,
    // The older phone form names no secret; setup takes only a host's link, so it is cleared and refused too.
    `#join=${CODE}`,
  ]) {
    await page.evaluate((value) => { history.replaceState(history.state, "", "/"); location.hash = value; }, fragment);
    await expect.poll(() => new URL(page.url()).hash).toBe("");
    await expect(page.getByRole("alert")).toHaveText(NOT_A_LINK);
    await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  }
  // A fragment that names no approval is none of the step's business and stays.
  await page.evaluate(() => { location.hash = "#top"; });
  await expect.poll(() => new URL(page.url()).hash).toBe("#top");
  expect(asked).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a session that ends on the step empties its field and leaves no listener that can start an approval", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page);
  const asked = watchAuth(page);
  await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
  await expect(addIt(page)).toBeEnabled();
  // Kept past the card's removal, to see what the detached field still holds.
  const input = await field(page).elementHandle();
  await switchAccount(page);
  expect(await input!.evaluate((element) => (element as HTMLInputElement).value)).toBe("");
  // A link opened in this tab now reaches no step: the old card's hashchange listener went with it.
  await page.evaluate((fragment) => { history.replaceState(history.state, "", "/"); location.hash = fragment; }, FRAGMENT);
  await settle(page);
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  // Nobody owns the link on the sign-in card, so it is taken out of the address bar, not left there (#801).
  expect(new URL(page.url()).hash).toBe("");
  expect(page.url()).not.toContain(KEY);
  expect(asked.filter((path) => path === "/auth/device-inspect")).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a link in the address whose hashchange hasn't fired yet is cleared when the step goes", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page);
  const asked = watchAuth(page);
  // "Not now" pressed in the same task that opened the link: the address holds the link, its hashchange is queued,
  // and the step that would have read it leaves first.
  await page.evaluate((fragment) => {
    history.replaceState(history.state, "", "/");
    location.hash = fragment;
    document.querySelector<HTMLButtonElement>("#own-device-later")!.click();
  }, FRAGMENT);
  expect(new URL(page.url()).hash).toBe("");
  await settle(page);
  await expect(page.locator("#welcome-title")).toHaveText("Welcome to infraternal");
  expect(page.url()).not.toContain(KEY);
  expect(asked.filter((path) => path === "/auth/device-inspect")).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a session that ends with a link in the address and no hashchange yet clears it at once", async ({ page }) => {
  await installEngine(page);
  await setUpToStep(page);
  await joinRoutes(page);
  const asked = watchAuth(page);
  // Put there without an event, as a hashchange still queued when the session ends leaves it.
  await page.evaluate((fragment) => { history.replaceState(history.state, "", `/${fragment}`); }, FRAGMENT);
  await switchAccount(page);
  expect(new URL(page.url()).hash).toBe("");
  expect(page.url()).not.toContain(KEY);
  expect(asked.filter((path) => path === "/auth/device-inspect")).toEqual([]);
  const engine = await page.evaluate(() => (window as unknown as { __joinDoubleState: { opened: number } }).__joinDoubleState);
  expect(engine.opened).toBe(0);
});

test("a step whose code arrives after the session ended draws nothing over sign-in", async ({ page }) => {
  await installEngine(page);
  await setUpToOpen(page);
  // Hold only the step's own chunk, the one that carries its title, the way a slow connection holds it.
  let release!: () => void;
  const released = new Promise<void>((done) => { release = done; });
  const held: string[] = [];
  await page.route(/\/chunk-[^/]+\.js$/, async (route) => {
    const response = await route.fetch();
    const body = await response.text();
    if (body.includes(TITLE)) {
      held.push(route.request().url());
      await released;
    }
    await route.fulfill({ response, body });
  });
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await expect.poll(() => held.length, { timeout: 30_000 }).toBeGreaterThan(0);
  await switchAccount(page);
  release();
  await settle(page);
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toBeVisible();
  await expect(page.getByRole("heading", { name: TITLE })).toHaveCount(0);
  await expect(page.locator("#welcome-title")).toHaveCount(0);
});

for (const how of ["pasted", "opened"] as const) {
  test(`a phone's review that the server puts under a ${how} link is refused before anything shows (review P1)`, async ({ page }) => {
    await installEngine(page);
    await setUpToStep(page);
    // A genuine link, but the server answers with a phone's review: no offer, no tag, only a name and an account it
    // chose. Under a link, only a machine review whose tag checks may reach an Approve control.
    await joinRoutes(page, { review: { mode: "device", hostname: "not-yours-01", account: "own_device_test", link: undefined } });
    if (how === "pasted") {
      await field(page).fill(`${new URL(page.url()).origin}/${FRAGMENT}`);
      await addIt(page).click();
    } else {
      await page.evaluate((fragment) => { history.replaceState(history.state, "", "/"); location.hash = fragment; }, FRAGMENT);
    }
    await expect(page.getByRole("alert")).toHaveText(MISMATCH);
    await expect(page.getByText("not-yours-01")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Approve/ })).toHaveCount(0);
    if (how === "pasted") await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-phone-review-refused-desktop.png"), animations: "disabled" });
    await page.getByRole("button", { name: "Back to infraternal" }).click();
    await expect(page.getByRole("heading", { name: TITLE })).toBeVisible();
  });
}

for (const profile of [
  { name: "desktop", viewport: { width: 1440, height: 900 }, touch: false },
  { name: "phone", viewport: { width: 393, height: 852 }, touch: true },
] as const) {
  test(`the step's states, for review: ${profile.name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: profile.viewport, colorScheme: "dark", deviceScaleFactor: 2, hasTouch: profile.touch, isMobile: profile.touch });
    const page = await context.newPage();
    await installEngine(page);
    await setUpToStep(page);
    const shot = (name: string) => page.screenshot({ path: tracerEvidencePath("JSD1-WEB", `own-device-${name}-${profile.name}.png`), animations: "disabled" });
    // Nothing on the card may run past its edges.
    const inside = await page.evaluate(() => {
      const card = document.querySelector(".auth-card")!.getBoundingClientRect();
      return [...document.querySelectorAll(".auth-card > *")].every((child) => {
        const box = child.getBoundingClientRect();
        // A hidden line has no box; it can't run past anything.
        if (box.width === 0 && box.height === 0) return true;
        return box.left >= card.left - 0.5 && box.right <= card.right + 0.5;
      });
    });
    expect(inside).toBe(true);
    await shot("step");
    await field(page).fill("https://other.example.org/");
    await expect(page.getByRole("alert")).toHaveText(NOT_A_LINK);
    await shot("not-a-link");
    const origin = new URL(page.url()).origin;
    await joinRoutes(page, { inspectStatus: 401 });
    await field(page).fill(`${origin}/${FRAGMENT}`);
    await addIt(page).click();
    await expect(page.getByRole("status").filter({ hasText: EXPIRED })).toBeVisible();
    // Back from the terminal with a fresh link to bring: still step 6 of 6 (#1105).
    await expectSetupStep(page, 6);
    await shot("expired");
    await page.unroute("**/auth/device-inspect");
    await joinRoutes(page);
    await field(page).fill(`${origin}/${FRAGMENT}`);
    await addIt(page).click();
    await expect(page.getByRole("heading", { name: `Add ${DEVICE}` })).toBeVisible();
    await expectSetupStep(page, 6);
    await shot("approval");
    await page.screenshot({ path: tracerEvidencePath("setup-steps", `6b-approval-${profile.name}.png`), animations: "disabled" });
    await page.getByRole("button", { name: "Approve", exact: true }).click();
    await expect(page.getByRole("heading", { name: `${DEVICE} is a device now` })).toBeVisible();
    await expectSetupStep(page, 7);
    await shot("added");
    await page.screenshot({ path: tracerEvidencePath("setup-steps", `6c-device-added-${profile.name}.png`), animations: "disabled" });
    await context.close();
  });
}
