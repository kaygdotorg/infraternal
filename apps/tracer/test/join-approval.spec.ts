/**
 * Join requests opened by their code (D311, #263, #580): a mocked request on the production build. A phone or tablet is
 * reviewed by its words and approved with a passkey tap. A host is approved only through its join link
 * (join-link-approval.spec.ts), so a host request opened by its code alone offers no approval (#801). Checks that the
 * code is read from the fragment and gone from the address bar before any request, that bad answers are refused, and
 * that the phone review is aligned and not clipped.
 */
import { expect, test, type Page } from "playwright/test";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { skipOwnDeviceStep } from "./helpers/owner-setup";

const CODE = "AbCdEfGhIjKlMnOp";
const FINGERPRINT = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde";
const LINK = `/#join=${CODE}`;

interface Mock {
  requests: string[];
  addressAtRequest: string[];
  /** Passkey ceremonies started for this approval (`device-approve-start`). */
  approvalStarts: () => number;
  /** Ordinary logins: a join's approval never needs one (#263, J134 P3-2). */
  logins: () => number;
  approvals: () => number;
}

/** A signed-in owner, one pending join request, and a passkey prompt that the test can count and refuse. */
async function mockJoin(page: Page, request: Record<string, unknown> = {}, options: { cancelPasskey?: boolean } = {}): Promise<Mock> {
  const requests: string[] = [];
  const addressAtRequest: string[] = [];
  let approvalStarts = 0;
  let logins = 0;
  let approvals = 0;
  await page.addInitScript((cancel) => {
    Object.defineProperty(navigator.credentials, "get", {
      configurable: true,
      value: () => {
        Object.defineProperty(window, "__passkeyPrompts", { configurable: true, value: ((window as { __passkeyPrompts?: number }).__passkeyPrompts ?? 0) + 1 });
        return cancel ? Promise.reject(new DOMException("cancelled", "NotAllowedError")) : new Promise(() => undefined);
      },
    });
  }, options.cancelPasskey ?? true);
  page.on("request", (seen) => {
    const url = new URL(seen.url());
    if (!url.pathname.startsWith("/auth/")) return;
    // The request line (path and query) must never carry the code; the fragment is not sent at all.
    requests.push(`${url.pathname}${url.search}`);
    addressAtRequest.push(new URL(page.url()).hash);
  });
  await page.route("**/auth/status", route => route.fulfill({ json: { setup_required: false } }));
  await page.route("**/auth/session", route => route.fulfill({ json: {
    user_id: "11111111-1111-4111-8111-111111111111",
    username: "fixture_owner",
    display_name: "Fixture owner",
    device: "Browser",
    fresh: Math.floor(Date.now() / 1000),
  } }));
  await page.route("**/auth/device-inspect", route => route.fulfill({ json: {
    kind: "join_machine", hostname: "build-01", mode: "system", key_fingerprint: FINGERPRINT, ...request,
  } }));
  await page.route("**/auth/login-start", async route => {
    logins += 1;
    await route.fulfill({ json: { ceremony: "login", options: { publicKey: {} } } });
  });
  await page.route("**/auth/device-approve-start", async route => {
    approvalStarts += 1;
    await route.fulfill({ json: { ceremony: "fixture", options: { publicKey: {
      challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      rpId: "localhost",
      allowCredentials: [],
      timeout: 30_000,
      userVerification: "required",
      extensions: { prf: { eval: { first: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } } },
    } } } });
  });
  await page.route("**/auth/device-approve-finish", async route => {
    approvals += 1;
    await route.fulfill({ json: { ok: true } });
  });
  return {
    requests, addressAtRequest, approvalStarts: () => approvalStarts, logins: () => logins, approvals: () => approvals,
  };
}

/** What a host request without a join link says instead of any Approve control (contracts/join-link.md §7, #801). */
const SCAN = "Scan the code on the device's screen to approve.";

/** A refused inspection retries the read; a host request without a join link then offers no approval (#801). */
test("a throttled host review retries without starting approval", async ({ page }) => {
  const mock = await mockJoin(page);
  await page.clock.install();
  await page.clock.pauseAt(Date.now() + 200);
  let inspections = 0;
  await page.route("**/auth/device-inspect", async route => {
    inspections++;
    if (inspections === 1) await route.fulfill({ status: 429, headers: { "Retry-After": "3" }, json: {} });
    else await route.fallback();
  });
  await page.goto(LINK);
  await expect(page.getByRole("timer")).toHaveText("Trying again in 3 seconds.");
  expect(inspections).toBe(1);
  await page.clock.fastForward(3000);
  await page.clock.resume();
  await expect(page.getByRole("alert")).toHaveText(SCAN);
  expect(inspections).toBe(2);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  expect(mock.approvalStarts()).toBe(0);
  expect(mock.approvals()).toBe(0);
});

test("the QR link's code is read from the fragment and removed from the address bar before any request", async ({ page }) => {
  const mock = await mockJoin(page);
  await page.goto(LINK);
  await expect(page.getByRole("alert")).toHaveText(SCAN);
  expect(await page.evaluate(() => location.hash)).toBe("");
  expect(await page.evaluate(() => location.href.includes("AbCdEf"))).toBe(false);
  expect(mock.requests.length).toBeGreaterThan(0);
  // No request line mentions the code, and the bar was already clean when the first one went out.
  expect(mock.requests.some(line => line.includes("AbCdEf"))).toBe(false);
  expect(mock.addressAtRequest.every(hash => hash === "")).toBe(true);
});

test("a host name that is not a plain host name is refused, never shown", async ({ page }) => {
  // The page accepts only the ASCII set `infraternal up` sends (#263, J134 P3-3), so markup and bidi never reach it.
  for (const hostname of ["<img src=x onerror=alert(1)>", "build-\u202e10-dliub"]) {
    await mockJoin(page, { hostname });
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
    await expect(page.locator("img")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  }
});

/** Sign a new owner up against the test double with a virtual passkey that counts its prompts. */
async function signUpWithVirtualPasskey(page: Page): Promise<void> {
  const context = page.context();
  await context.request.post("/__mock/reset");
  const setup = await (await context.request.get("/__mock/setup-token")).json() as { setup_token: string };
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  await page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    Object.defineProperty(navigator.credentials, "get", {
      configurable: true,
      value: (options: CredentialRequestOptions) => {
        document.documentElement.dataset.passkeyGets = String(Number(document.documentElement.dataset.passkeyGets ?? "0") + 1);
        return get(options);
      },
    });
  });
  await page.goto("/?mock=1");
  await page.locator("#setup-token").fill(setup.setup_token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("join_approval_test");
  await page.locator("#setup-display-name").fill("Join approval test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await skipOwnDeviceStep(page);
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();

}

test("a host request without a join link offers no approval and never starts a passkey tap (#801)", async ({ page }) => {
  // A host's request carries `link: null` when it came without a join link (§7 "Downgrade is closed").
  const mock = await mockJoin(page, { mode: "user", link: null });
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveText(SCAN);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  expect(mock.approvalStarts()).toBe(0);
});

test("a request that has expired offers no approval and says what to do", async ({ page }) => {
  await mockJoin(page);
  await page.route("**/auth/device-inspect", route => route.fulfill({ status: 401, json: { error: "authorization failed" } }));
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("infraternal up again");
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("a sign-in answer behind a join link is refused", async ({ page }) => {
  await mockJoin(page);
  await page.route("**/auth/device-inspect", route => route.fulfill({ json: { device: "kayg-laptop", scopes: ["hosts:read", "terminal:connect", "actions:dry-run"], lifetime_seconds: 86400 } }));
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("two codes in one link are refused before any request", async ({ page }) => {
  let authRequests = 0;
  await page.route("**/auth/**", async route => { authRequests += 1; await route.fulfill({ json: {} }); });
  await page.goto("/#join=AbCdEfGhIjKlMnOp&join=QwErTyUiOpAsDfGh");
  await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
  await expect(page.getByRole("alert")).toContainText("more than one code");
  expect(await page.evaluate(() => location.hash)).toBe("");
  expect(authRequests).toBe(0);
});

/** A waiting phone as the server reviews it (#580): no match words (Q-U5DEV (b), contracts/join-link.md §10). */
const PHONE = { hostname: "iphone", mode: "device", account: "Fixture owner" };
/** The tick a phone's review asks for instead of words. */
const SETTING_UP = "I'm setting up this device right now";
/** An entry of the waiting list: a 32-byte digest in unpadded base64url. */
const ENTRY = "E".repeat(43);

test("a phone is reviewed by its name, type and account, from its link, with no words", async ({ page }) => {
  const mock = await mockJoin(page, PHONE);
  await page.goto(LINK);
  await expect(page.getByRole("heading", { name: "Approve iphone?" })).toBeVisible();
  await expect(page.getByText("Match words")).toHaveCount(0);
  const facts = page.getByRole("list", { name: "Device to approve" });
  await expect(facts.getByText("Phone or tablet", { exact: true })).toBeVisible();
  await expect(facts.getByText("Fixture owner", { exact: true })).toBeVisible();
  // A phone shows no code and no key, so the page asks for neither.
  await expect(page.locator("#device-approval-code")).toHaveCount(0);
  await expect(page.getByText("Host key", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Back to infraternal" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toBeDisabled();
  await page.getByText(SETTING_UP).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "passkey prompt was cancelled" })).toBeVisible();
  expect(mock.approvalStarts()).toBe(1);
  expect(mock.approvals()).toBe(0);
});

test("a phone review without its account offers no approval", async ({ page }) => {
  for (const bad of [{ account: undefined }, { account: "" }]) {
    await mockJoin(page, { ...PHONE, ...bad });
    await page.goto("about:blank");
    await page.goto(LINK);
    await expect(page.getByRole("heading", { name: "Can't add this device" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  }
});

test("a waiting-list entry is approved by one passkey tap and offers the way back", async ({ page }) => {
  await signUpWithVirtualPasskey(page);
  const bodies: Array<{ path: string; body: Record<string, unknown> }> = [];
  await page.route("**/auth/device-inspect", async route => {
    bodies.push({ path: "inspect", body: route.request().postDataJSON() as Record<string, unknown> });
    await route.fulfill({ json: { kind: "join_machine", key_fingerprint: FINGERPRINT, ...PHONE } });
  });
  await page.route("**/auth/device-approve-start", async route => {
    bodies.push({ path: "start", body: route.request().postDataJSON() as Record<string, unknown> });
    const login = await route.fetch({ url: new URL("/auth/login-start", route.request().url()).href, postData: "{}" });
    await route.fulfill({ json: { ...(await login.json() as object), ceremony: "approval" } });
  });
  await page.route("**/auth/device-approve-finish", async route => {
    const { proof, ...body } = route.request().postDataJSON() as Record<string, unknown>;
    expect(typeof proof).toBe("object");
    bodies.push({ path: "finish", body });
    await route.fulfill({ json: { ok: true } });
  });
  await page.goto("about:blank");
  await page.goto(`/?mock=1#waiting=${ENTRY}`);
  await expect(page.getByRole("heading", { name: "Approve iphone?" })).toBeVisible();
  expect(await page.evaluate(() => location.hash)).toBe("");
  await expect(page.getByRole("button", { name: "Back to infraternal" })).toBeVisible();
  await page.getByText(SETTING_UP).click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();
  await expect(page.getByText("iphone connects by itself now.", { exact: true })).toBeVisible();
  // The quiet action at the card's end leaves the same visible space under its text as above the mark.
  const ends = await page.evaluate(() => {
    const rect = (selector: string) => document.querySelector(selector)!.getBoundingClientRect();
    const text = document.createRange();
    text.selectNodeContents(document.querySelector("#device-approval-back")!);
    return { top: rect(".auth-mark").top - rect(".auth-card").top, bottom: rect(".auth-card").bottom - text.getBoundingClientRect().bottom };
  });
  expect(Math.abs(ends.top - ends.bottom)).toBeLessThanOrEqual(3);
  expect(bodies).toEqual([
    { path: "inspect", body: { request: ENTRY } },
    { path: "start", body: { request: ENTRY } },
    { path: "finish", body: { request: ENTRY, ceremony: "approval" } },
  ]);
  const evidence = process.env.INFRATERAL_SIGNIN_EVIDENCE_DIR;
  if (evidence) {
    await mkdir(evidence, { recursive: true });
    await page.screenshot({ path: join(evidence, "device-approved.png"), animations: "disabled" });
  }
  await page.getByRole("button", { name: "Back to infraternal" }).click();
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();
});

for (const profile of [
  { name: "desktop", viewport: { width: 1440, height: 900 }, scale: 2, touch: false },
  { name: "phone", viewport: { width: 393, height: 852 }, scale: 3, touch: true },
  { name: "narrow", viewport: { width: 320, height: 700 }, scale: 2, touch: true },
]) {
  test.describe(`device approval layout, ${profile.name} ${profile.viewport.width}×${profile.viewport.height}`, () => {
    test.use({ viewport: profile.viewport, deviceScaleFactor: profile.scale, hasTouch: profile.touch, isMobile: profile.touch });

    for (const [label, hostname] of [["iphone", "iphone"], ["long", `ipad-${"studio".repeat(20)}`]] as const) {
      test(`blocks share one left edge and nothing leaves the card (${label} name)`, async ({ page }) => {
        await mockJoin(page, { ...PHONE, hostname });
        await page.goto(`/#waiting=${ENTRY}`);
        await expect(page.getByRole("heading", { name: `Approve ${hostname}?` })).toBeVisible();
        const measured = await page.evaluate(() => {
          const box = (selector: string) => {
            const rect = document.querySelector<HTMLElement>(selector)!.getBoundingClientRect();
            return { left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom, centerY: rect.top + rect.height / 2 };
          };
          return {
            blocks: ["#device-approval-title", ".auth-lede", ".device-approval-kv", ".auth-check", ".device-approval-note", "#device-approval-approve"].map(selector => ({ selector, ...box(selector) })),
            tick: box("#device-approval-code-match"),
            tickText: box(".auth-check span"),
            card: box(".auth-card"),
            scroll: document.documentElement.scrollWidth,
          };
        });
        const edge = measured.blocks.find(block => block.selector === ".auth-lede")!.left;
        for (const block of measured.blocks) {
          expect(Math.abs(block.left - edge), `${block.selector} left edge`).toBeLessThanOrEqual(0.5);
          expect(block.right, `${block.selector} stays in the card`).toBeLessThanOrEqual(measured.card.right);
        }
        expect(Math.abs(measured.tick.centerY - measured.tickText.centerY)).toBeLessThanOrEqual(0.5);
        expect(measured.scroll).toBeLessThanOrEqual(profile.viewport.width);
        const evidence = process.env.INFRATERAL_SIGNIN_EVIDENCE_DIR;
        if (evidence) {
          await mkdir(evidence, { recursive: true });
          for (const theme of ["dark", "light"] as const) {
            await page.emulateMedia({ colorScheme: theme });
            await page.screenshot({ path: join(evidence, `device-${label}-${profile.name}-${theme}.png`), animations: "disabled", fullPage: true });
          }
        }
      });
    }
  });
}
