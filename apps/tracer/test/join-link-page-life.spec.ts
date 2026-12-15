// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How long a page keeps a join link it read while signed out (#901 G4 r3, contracts/join-link.md
 * §3), on the preview build.
 *
 * The page reads the link before its first request and waits for sign-in. Its secret lives from that read: when the
 * page is put away (pagehide, as for the back-forward cache) or ten minutes pass, the secret is zeroed and the whole
 * pending link, code included, is dropped in the same task. A page shown again then says to open the link again, and
 * a sign-in afterwards opens no review: a zeroed secret must never reach the join engine, where all-zero bytes would
 * be a secret anyone knows.
 *
 * The join engine is the preview's stand-in, `window.__tracerJoinEngineDouble`, counting what it was given.
 */
import { expect, test, type Page } from "playwright/test";
import { skipOwnDeviceStep } from "./helpers/owner-setup";
import { tracerEvidencePath } from "./evidence-path";

/** The request's user code. */
const CODE = "AbCdEfGhIjKlMnOp";
/** The link's secret as `k` carries it: 43 canonical base64url characters. */
const KEY = "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tA";
/** The join link the device shows, as a path on this origin. */
const LINK = `/#join=${CODE}&k=${KEY}`;
/** What the page says once the secret is gone. */
const REOPEN = "This page was closed while the link was open. Open the link again from the device.";

/** Install the stand-in engine before the page's code runs; it records every secret it is given. */
async function installEngine(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const opened: number[][] = [];
    Object.defineProperty(window, "__joinDoubleOpened", { configurable: true, get: () => opened.map((secret) => [...secret]) });
    (window as unknown as { __tracerJoinEngineDouble: unknown }).__tracerJoinEngineDouble = {
      async open(secret: Uint8Array) {
        opened.push([...secret]);
        throw { failure: "mismatch" };
      },
      async roster() { return { generation: 1, release: () => undefined }; },
      async unlock() { throw { failure: "not-admin" }; },
    };
  });
}

/** The secrets the stand-in engine was given. */
function opened(page: Page): Promise<number[][]> {
  return page.evaluate(() => (window as unknown as { __joinDoubleOpened: number[][] }).__joinDoubleOpened);
}

/**
 * Set an owner up on a fresh test double with a virtual passkey, drop the cookies, and open the link signed out: the
 * page waits on its sign-in card with the link pending. Returns the paths of every `/auth/device-inspect` request.
 */
async function openLinkSignedOut(page: Page): Promise<string[]> {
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
  await page.locator("#setup-username").fill("page_life_test");
  await page.locator("#setup-display-name").fill("Page life test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await skipOwnDeviceStep(page);
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();
  await context.clearCookies();
  await installEngine(page);
  const inspected: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path === "/auth/device-inspect") inspected.push(path);
  });
  await page.goto("about:blank");
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  return inspected;
}

test("a page restored after it was put away says to open the link again, and never reopens its code", async ({ page }) => {
  const inspected = await openLinkSignedOut(page);
  // What the back-forward cache does to the page: put away, then shown again as it was.
  await page.evaluate(() => {
    dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
    dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  await expect(page.getByText(REOPEN)).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with passkey" })).toHaveCount(0);
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "join-link-reopen-desktop.png"), animations: "disabled" });
  expect(inspected).toEqual([]);
  expect(await opened(page)).toEqual([]);
});

test("a sign-in after the page was put away opens no review, so no zeroed secret reaches the engine", async ({ page }) => {
  const inspected = await openLinkSignedOut(page);
  // Put away, then brought back without a restore event (the sign-in card is still there).
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  // The app opens as after any sign-in (the double's badge shows only under `?mock=1`, which a link's address lacks).
  await expect(page.getByRole("region", { name: "Console" })).toBeVisible();
  expect(inspected).toEqual([]);
  expect(await opened(page)).toEqual([]);
});

test("a link's life starts when the page reads it: ten minutes on the sign-in card drop it", async ({ page }) => {
  await page.clock.install();
  const inspected = await openLinkSignedOut(page);
  await page.clock.fastForward("10:01");
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  // The app opens as after any sign-in (the double's badge shows only under `?mock=1`, which a link's address lacks).
  await expect(page.getByRole("region", { name: "Console" })).toBeVisible();
  expect(inspected).toEqual([]);
  expect(await opened(page)).toEqual([]);
});

// Each form loads in its own page: a second `goto` that differs only in its fragment would be a same-page jump.
for (const [name, fragment] of [
  // `%6b` is `k`: the older phone reader would take the code and leave the key in the address.
  ["an encoded key name", `#join=${CODE}&%6b=${KEY}`],
  // Both names encoded: no plain `join=` or `k=` anywhere, so only the classifier sees an approval here (#801).
  ["encoded join and key names", `#%6aoin=${CODE}&%6b=${KEY}`],
  // A leading `?` that a form decoder strips: the older reader used to take this as a phone link (#801).
  ["a leading question mark", "#?join=abcdefghijklmnop&extra=x"],
  // Encoded twice, `;` as the separator, and full-width letters (#801).
  ["names encoded twice", `#%256aoin=${CODE}&%256b=${KEY}`],
  ["semicolons", `#x=y;join=${CODE};k=${KEY}`],
  ["full-width names", `#\uff2a\uff2f\uff29\uff2e=${CODE}&\uff4b=${KEY}`],
  // A full-width `％` that NFKC turns into an escape, an invalid byte beside a valid name, and a fragment too long to
  // decode (#801).
  ["full-width percent signs", `#\uff056aoin=${CODE}&\uff056b=${KEY}`],
  ["an invalid byte", `#%FF%EF%BD%8B=${KEY}`],
  // Combining marks that composing forms would fold into `ń` and `ḱ`, and a full-width `％` with a combining dot
  // (#801).
  ["combining accents", `#jo%69n%CC%81=${CODE}&%6b%CC%81=${KEY}`],
  ["a full-width percent sign with a combining dot", `#join=${CODE}&%EF%BC%856b%CC%87=${KEY}`],
  // No approval name at all: only its length makes it strict, so whatever it carries leaves the address bar.
  ["an oversized fragment", `#x=${KEY}&pad=${"a".repeat(4096)}`],
] as const) {
  test(`a link behind ${name} is refused and leaves the address bar clean`, async ({ page }) => {
    await installEngine(page);
    const inspected: string[] = [];
    page.on("request", (request) => {
      if (new URL(request.url()).pathname === "/auth/device-inspect") inspected.push(request.url());
    });
    await page.goto(`/${fragment}`);
    await expect(page.getByText("This link is incomplete. Copy or scan it again from the device.")).toBeVisible();
    expect(new URL(page.url()).hash).toBe("");
    expect(page.url()).not.toContain(KEY);
    expect(page.url()).not.toContain("abcdefghijklmnop");
    expect(inspected).toEqual([]);
    expect(await opened(page)).toEqual([]);
  });
}
