// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Checks the key review's read and write requests in the signed-in shell. The revoke route answers as the server does: a
 * dry run first, which returns a one-use review token, then a commit that spends it (#822, #580).
 */
import { expect, test, type Locator, type Page, type Request } from "playwright/test";

/** One active fixture key, identified by its public one-way handle, in the shape the server lists it. */
const key = { id: "fixture-key", device: "Build runner", name: "Build runner", scopes: ["status:read"], state: "active", expires_at: 2_000_000_000, hard_expires_at: null };

/** The server's own reply to `POST /auth/api-list`: a page of keys and the cursor of the next page, or null. */
const listing = (keys: unknown[], next_cursor: number | null = null) => ({ keys, next_cursor });

/**
 * The API keys group on Settings, Access, once the shell has mounted it.
 *
 * A cold shell takes about 5.7 s to mount here (#580): the page has no cache, the test link has a 300 ms round trip over
 * HTTP/1.1, and the shell's ~35 chunks queue on six connections. So the mount gets the suite's usual 15 s shell wait.
 * The group asks for the list the moment it exists, and the caller's checks on its answer keep the default wait. A retry,
 * back-off or fixed delay inside the group still fails them, whatever the shell's start costs.
 */
async function keysGroup(page: Page): Promise<Locator> {
  const group = page.locator(".sh-access-keys-group");
  await expect(group).toBeAttached({ timeout: 15_000 });
  return group;
}

/** The review tokens the fixture's dry runs hand out, shaped like the server's (43 URL-safe characters), one per dry run. */
const token = (n: number): string => `${"t".repeat(42)}${n}`;

/** Where the fixture keeps the keys it lists and every revoke body the page sent, in order. */
interface KeyServer {
  keys: typeof key[];
  bodies: Array<Record<string, unknown>>;
  /** When set, the fixture refuses the next commit as the server refuses a stale token (400). */
  expireNext?: boolean;
  /** When set, the dry run names this key ID instead of the one asked for. */
  reviewOther?: string;
  /** Fields merged into every dry run's answer, such as `revocable: false` or `tap_required: true`. */
  review?: Record<string, unknown>;
  /** When set, every dry run is refused as the server refuses one past the open-review limit (429). */
  throttle?: boolean;
  /** A dry run for a key ID listed here waits for its promise before it answers, so two reviews can overlap. */
  holds?: Map<string, Promise<void>>;
}

/**
 * Answers `/auth/api-list` and `/auth/api-revoke` for `page` the way the server does (crates/infraternal-server/src/auth,
 * `Revoke` is `deny_unknown_fields` with a required `dry_run`): a body with any other field, or without `dry_run`, is a
 * 400; a dry run returns the server's review and a fresh one-use token; a commit must spend the latest token for the same
 * key, once. A body such as `{id, confirm_name}` is therefore refused, as the real server refuses it.
 */
async function serveKeys(page: Page, server: KeyServer): Promise<void> {
  const open = new Map<string, string>();
  let issued = 0;
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: listing(server.keys) }));
  await page.route("**/auth/api-revoke", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    server.bodies.push(body);
    const fields = Object.keys(body);
    if (typeof body.id !== "string" || typeof body.dry_run !== "boolean" || fields.some((field) => !["id", "dry_run", "review_token"].includes(field))) {
      return route.fulfill({ status: 400, json: { error: "invalid request" } });
    }
    const target = server.keys.find(({ id }) => id === body.id);
    if (body.dry_run) {
      if (body.review_token !== undefined) return route.fulfill({ status: 400, json: { error: "invalid request" } });
      if (!target) return route.fulfill({ status: 404, json: { error: "not found" } });
      if (server.throttle) return route.fulfill({ status: 429, headers: { "Retry-After": "60" }, json: { error: "too many requests" } });
      // The token is issued when the request arrives, as on the server; only the answer waits.
      issued += 1;
      const mine = issued;
      open.set(token(mine), body.id);
      const named = server.reviewOther ?? target.id;
      await server.holds?.get(target.id);
      return route.fulfill({ json: {
        id: named, name: `${target.device} (reviewed)`, device: `${target.device} (reviewed)`, active: true, revocable: true, state: "active",
        ended_at: null, reason: null, dry_run: true, label: `Revoke ${target.device}`, effect: "Apps using this key lose access.",
        review_token: token(mine), review_expires_in: 120, ...server.review,
      } }).catch(() => {}); // the page may have abandoned a held review; nothing is left to answer
    }
    const spent = typeof body.review_token === "string" ? open.get(body.review_token) : undefined;
    if (typeof body.review_token === "string") open.delete(body.review_token);
    if (server.expireNext || spent !== body.id) {
      server.expireNext = false;
      return route.fulfill({ status: 400, json: { error: "invalid request" } });
    }
    server.keys = server.keys.filter(({ id }) => id !== body.id);
    return route.fulfill({ json: { id: body.id, revoked: true } });
  });
}

/** The commits among the revoke bodies: the only requests that change anything. */
const commits = (server: KeyServer) => server.bodies.filter((body) => body.dry_run === false);

/** What one confirmed revoke of the fixture key sends: the server's review, then the commit that spends its token. */
const REVOKE_BODIES = (n = 1) => [{ id: key.id, dry_run: true }, { id: key.id, dry_run: false, review_token: token(n) }];

/** A second live key, so two reviews can overlap on one page. */
const other = { ...key, id: "other-key", device: "Deploy bot", name: "Deploy bot" };

/** A promise and the function that settles it: holds one dry run until the test lets it answer. */
function gate(): { wait: Promise<void>; open(): void } {
  let open = (): void => {};
  const wait = new Promise<void>((resolve) => { open = resolve; });
  return { wait, open };
}

/** Opens Settings → Access at desktop size with `server`'s keys and waits for the first row. */
async function openAccess(page: Page, server: KeyServer): Promise<void> {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await serveKeys(page, server);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  // The first row waits for a cold start of the app, as the other Access checks here do.
  await expect(page.locator(".sh-key-leaf").first()).toBeVisible({ timeout: 20_000 });
}

/** The row of the key named `device` on Access. */
const keyRow = (page: Page, device: string) => page.locator(".sh-key-item", { has: page.locator(".sh-key-name", { hasText: device }) });

/**
 * Resolves once the page's dry run for `id` has ended either way: answered, or abandoned by the page (a stale review is
 * aborted). Call it before the click that starts that dry run.
 */
function dryRunSettled(page: Page, id: string): Promise<void> {
  return new Promise((resolve) => {
    const settled = (request: Request): void => {
      if (new URL(request.url()).pathname !== "/auth/api-revoke") return;
      const body = request.postDataJSON() as { id: string; dry_run: boolean };
      if (body.id !== id || !body.dry_run) return;
      page.off("requestfinished", settled);
      page.off("requestfailed", settled);
      resolve();
    };
    page.on("requestfinished", settled);
    page.on("requestfailed", settled);
  });
}

/** A direct link must be as safe as opening review from a key row. */
const review = `/?mock=1&proto=product&fresh=1&theme=ink#/settings/access/api-keys/revoke/${key.id}`;

test("key review shows the server's review and commits only on Revoke key", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const server: KeyServer = { keys: [key], bodies: [] };
  await serveKeys(page, server);
  const logged: string[] = [];
  page.on("console", (message) => logged.push(message.text()));
  await page.goto(review);
  // The question is the dry run's, not the list's: the server's name for the key, and its ID.
  await expect(page.getByRole("heading", { name: "Revoke Build runner (reviewed)?" })).toBeVisible({ timeout: 20_000 });
  await expect(page.locator(".ui-impact")).toContainText(key.id);
  expect(server.bodies).toEqual([{ id: key.id, dry_run: true }]);
  await page.getByRole("button", { name: "Keep key", exact: true }).click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/fixture-key$/);
  expect(commits(server)).toEqual([]);

  await page.goto(review);
  await page.locator(".ui-impact").getByRole("button", { name: "Revoke key", exact: true }).click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys$/);
  expect(commits(server)).toEqual([{ id: key.id, dry_run: false, review_token: token(2) }]);
  // The token is never logged, put in the address or kept in storage.
  const kept = await page.evaluate(() => JSON.stringify({ href: location.href, local: { ...localStorage }, session: { ...sessionStorage } }));
  for (const text of [...logged, kept]) expect(text).not.toContain("t".repeat(42));
});

test("a stale review token is refused with a clear reason, and the key stays", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const server: KeyServer = { keys: [key], bodies: [], expireNext: true };
  await serveKeys(page, server);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await page.locator(".sh-key-quick-revoke").click({ timeout: 20_000 });
  await page.getByRole("group", { name: "Revoke Build runner (reviewed)?" }).getByRole("button", { name: "Revoke", exact: true }).click();
  const group = page.locator(".sh-access-keys-group");
  await expect(group).toContainText("This review has expired or no longer matches the key. Review it again before revoking it.");
  await group.getByRole("button", { name: "Try again" }).click();
  await expect(page.locator(".sh-key-leaf")).toContainText("Build runner");
  // A second, fresh review goes through.
  await page.locator(".sh-key-quick-revoke").click();
  await page.getByRole("group", { name: "Revoke Build runner (reviewed)?" }).getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(group).toContainText("No API keys");
  expect(commits(server).map(({ review_token }) => review_token)).toEqual([token(1), token(2)]);
});

test("a review that names another key never reaches the confirm step", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const server: KeyServer = { keys: [key], bodies: [], reviewOther: "other-key" };
  await serveKeys(page, server);
  await page.goto(review);
  await expect(page.getByText("The server couldn’t review this key. Try again.")).toBeVisible({ timeout: 20_000 });
  await expect(page.locator(".ui-impact")).toHaveCount(0);
  expect(commits(server)).toEqual([]);
});

test("key review stays unavailable with a bare-list reply the server no longer sends", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: [{ id: key.id, device: key.device, scopes: key.scopes, expires_at: key.expires_at, active: true }] }));
  const writes: string[] = [];
  await page.route("**/auth/api-revoke", (route) => {
    writes.push(route.request().url());
    return route.fulfill({ json: { ok: true } });
  });
  // The list is read on Access (the review page asks the server's dry run instead), so a malformed list shows no row there.
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await expect(page.getByText("Couldn’t read your API keys.", { exact: true })).toBeVisible({ timeout: 15_000 });
  await expect(page.locator(".sh-key-quick-revoke")).toHaveCount(0);
  expect(writes).toEqual([]);
});

test("a key on Access opens its facts in its row and asks before it revokes", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const server: KeyServer = { keys: [key], bodies: [] };
  await serveKeys(page, server);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const leaf = page.locator(".sh-key-leaf");
  // The shell opens the address only after it has restored the saved workspace, which on a loaded host can take longer than the
  // default five seconds; the first wait is long and everything after it, once the shell is up, keeps the default.
  await expect(leaf).toContainText("Build runner", { timeout: 20_000 });
  await leaf.click();
  await expect(leaf).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator(".sh-key-expand")).toContainText(key.id);
  await page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Build runner" }).click();
  await expect(page.locator(".sh-key-revoke-text")).toHaveText("Revoke Build runner (reviewed)? Apps using this key lose access.");
  await page.keyboard.press("Escape");
  await expect(page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Build runner" })).toBeFocused();
  await leaf.click();
  await expect(page.locator(".sh-key-expand")).toHaveCount(0);
  expect(commits(server)).toEqual([]);

  // Each Revoke asks the server for a review first; the row's question carries the server's name for the key.
  await page.locator(".sh-key-quick-revoke").click();
  const ask = page.getByRole("group", { name: "Revoke Build runner (reviewed)?" });
  await ask.getByRole("button", { name: "Cancel" }).click();
  await expect(ask).toHaveCount(0);
  expect(commits(server)).toEqual([]);
  await page.locator(".sh-key-quick-revoke").click();
  await ask.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(page.locator(".sh-access-keys-group")).toContainText("No API keys");
  // Three reviews (the facts' Revoke, a cancelled row question, the confirmed one) and one commit with the last token.
  expect(server.bodies).toEqual([{ id: key.id, dry_run: true }, { id: key.id, dry_run: true }, ...REVOKE_BODIES(3)]);
});

test("the keys on Access can be asked for again after a failure, and open their own page on a phone", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let fails = true;
  await page.route("**/auth/api-list", (route) => fails ? route.fulfill({ status: 500, json: {} }) : route.fulfill({ json: listing([key]) }));
  await page.setViewportSize({ width: 393, height: 852 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const again = (await keysGroup(page)).getByRole("button", { name: "Try again" });
  await expect(again).toBeVisible();
  fails = false;
  await again.click();
  await page.locator(".sh-key-leaf").click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/fixture-key$/);
});

test("an account with no keys sees an empty list, not an error", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: listing([]) }));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await expect(await keysGroup(page)).toContainText("No API keys");
  await expect(page.getByText("Couldn’t read your API keys.")).toHaveCount(0);
  await expect(page.locator(".sh-access-keys-group").getByRole("button", { name: "Try again" })).toHaveCount(0);
});

test("the keys list follows the cursor, hides ended keys and shows a key with no expiry", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const ended = { ...key, id: "ended-key", device: "Old laptop", state: "ended", ended_at: 1_700_000_000, ended_by: "system", reason: "expired" };
  const forever = { ...key, id: "forever-key", device: "Standing key", expires_at: null };
  const asked: unknown[] = [];
  await page.route("**/auth/api-list", (route) => {
    const body = route.request().postDataJSON() as { after?: number };
    asked.push(body);
    return route.fulfill({ json: body.after === 7 ? listing([forever]) : listing([ended, key], 7) });
  });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const group = await keysGroup(page);
  await expect(group).toContainText("Build runner");
  await expect(group).toContainText("Standing key");
  await expect(group).toContainText("Never");
  await expect(group).not.toContainText("Old laptop");
  expect(asked).toEqual([{}, { after: 7 }]);
});

test("a cursor that does not move forward fails at once instead of looping", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let asked = 0;
  await page.route("**/auth/api-list", (route) => { asked += 1; return route.fulfill({ json: listing([key], 7) }); });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await expect(await keysGroup(page)).toContainText("Couldn’t read your API keys.");
  expect(asked).toBe(2);
});

test("two overlapping row reviews: the first answer arrives late, opens no question and cannot revoke the second key", async ({ page }) => {
  const holdFirst = gate();
  const server: KeyServer = { keys: [key, other], bodies: [], holds: new Map([[key.id, holdFirst.wait]]) };
  await openAccess(page, server);
  const late = dryRunSettled(page, key.id);
  await keyRow(page, "Build runner").locator(".sh-key-quick-revoke").click();
  await keyRow(page, "Deploy bot").locator(".sh-key-quick-revoke").click();
  const second = page.getByRole("group", { name: "Revoke Deploy bot (reviewed)?" });
  await expect(second).toBeVisible();
  // The first review answers after the second: it is stale, so no question for it may appear.
  holdFirst.open();
  await late;
  await expect(page.getByRole("group", { name: "Revoke Build runner (reviewed)?" })).toHaveCount(0);
  await second.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(keyRow(page, "Deploy bot")).toHaveCount(0);
  await expect(keyRow(page, "Build runner")).toHaveCount(1);
  expect(commits(server).map(({ id }) => id)).toEqual([other.id]);
});

test("a row review for another key closes the facts' open question, so it cannot revoke the wrong key", async ({ page }) => {
  const server: KeyServer = { keys: [key, other], bodies: [] };
  await openAccess(page, server);
  await keyRow(page, "Build runner").locator(".sh-key-leaf").click();
  await page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Build runner" }).click();
  const facts = page.locator(".sh-key-revoke-confirm");
  await expect(facts).toContainText("Revoke Build runner (reviewed)?");
  await keyRow(page, "Deploy bot").locator(".sh-key-quick-revoke").click();
  const second = page.getByRole("group", { name: "Revoke Deploy bot (reviewed)?" });
  await expect(second).toBeVisible();
  // The facts still name Build runner, but the open review is now Deploy bot's: their question must be gone.
  await expect(facts).toBeHidden();
  await second.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(keyRow(page, "Deploy bot")).toHaveCount(0);
  expect(commits(server).map(({ id }) => id)).toEqual([other.id]);
});

test("a repaint while a review is in flight drops that review, so a later question spends only its own", async ({ page }) => {
  const holdFirst = gate();
  const server: KeyServer = { keys: [key, other], bodies: [], holds: new Map([[key.id, holdFirst.wait]]) };
  await openAccess(page, server);
  const late = dryRunSettled(page, key.id);
  await keyRow(page, "Build runner").locator(".sh-key-quick-revoke").click();
  // Opening another row's facts repaints the rows while the first dry run is still out.
  await keyRow(page, "Deploy bot").locator(".sh-key-leaf").click();
  await page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Deploy bot" }).click();
  await expect(page.locator(".sh-key-revoke-confirm")).toContainText("Revoke Deploy bot (reviewed)?");
  holdFirst.open();
  await late;
  await expect(page.getByRole("group", { name: "Revoke Build runner (reviewed)?" })).toHaveCount(0);
  await page.locator(".sh-key-revoke-confirm").getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(keyRow(page, "Deploy bot")).toHaveCount(0);
  await expect(keyRow(page, "Build runner")).toHaveCount(1);
  expect(commits(server).map(({ id }) => id)).toEqual([other.id]);
});

for (const refusal of [
  { name: "a key that adds machines (tap_required)", server: { review: { tap_required: true, join_policy_id: "00000000-0000-0000-0000-000000000001" } }, says: "This key adds machines, so revoking it needs a passkey check this page can’t ask for." },
  { name: "a key that is no longer revocable", server: { review: { revocable: false, active: false, state: "ended" } }, says: "This key is no longer active." },
  { name: "too many open reviews (429)", server: { throttle: true }, says: "Too many key reviews are open. Wait a minute and try again." },
] as const) {
  test(`${refusal.name} gets its reason and no question`, async ({ page }) => {
    const server: KeyServer = { keys: [key], bodies: [], ...refusal.server };
    await openAccess(page, server);
    await page.locator(".sh-key-quick-revoke").click();
    await expect(page.locator(".sh-access-keys-group")).toContainText(refusal.says);
    await expect(page.getByRole("group", { name: /^Revoke / })).toHaveCount(0);
    expect(commits(server)).toEqual([]);
    // The review page refuses the same way, with no Revoke key button.
    await page.goto(review);
    await expect(page.getByText(refusal.says, { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(page.locator(".ui-impact")).toHaveCount(0);
    expect(commits(server)).toEqual([]);
  });
}

test("a refused commit on the review page leaves the reason and the way back, not dead buttons", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const server: KeyServer = { keys: [key], bodies: [], expireNext: true };
  await serveKeys(page, server);
  await page.goto(review);
  await page.locator(".ui-impact").getByRole("button", { name: "Revoke key", exact: true }).click({ timeout: 20_000 });
  await expect(page.getByText("This review has expired or no longer matches the key. Review it again before revoking it.", { exact: true })).toBeVisible();
  await expect(page.locator(".ui-impact")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Back to API keys" })).toBeVisible();
});
