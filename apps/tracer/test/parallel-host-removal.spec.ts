/**
 * Production-build proof that removals of different hosts run in parallel in the browser (#519). The server admits eight
 * at once; the page used to refuse a second one while any was running. Each case drives the real palette against a
 * routed server whose approved writer answers are held until the test lets them go, so "in flight" is observable.
 */
import { addHostApprovalPasskey, routeHostApproval } from "./host-approval-fixture";
import { expect, test, type Page } from "playwright/test";
import { decodeMuxedFrame, encodeMuxedFrame } from "../../../packages/protocol/src/codec";
import { tracerEvidencePath } from "./evidence-path";

/** The two hosts the routed server lists; ids are canonical UUIDs because the page refuses any other id. */
const HOSTS = [
  { id: "11111111-2222-3333-4444-555555555555", name: "worker-one" },
  { id: "22222222-3333-4444-5555-666666666666", name: "worker-two" },
] as const;

/** What a case can watch and steer on the routed server. */
interface Fixture {
  /** Paths seen, in order, as `path:host_id` for the removal steps. */
  calls: string[];
  /** Lets every held approved writer answer go. */
  release(): void;
}

/** Routes the removal endpoints and a two-host list, then opens the product. */
async function open(page: Page, options: { held?: boolean; theme: string }): Promise<Fixture> {
  await page.request.post("/__mock/reset");
  const calls: string[] = [];
  await addHostApprovalPasskey(page);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const gone = new Set<string>();
  let push: (() => void) | undefined;
  await page.route("**/remote/hosts/actions", (route) => route.fulfill({ json: { id: "remote.host.remove", label: "Remove host" } }));
  await page.route("**/remote/hosts/remove/start", (route) => {
    const id = (route.request().postDataJSON() as { host_id: string }).host_id;
    calls.push(`start:${id}`);
    const host = HOSTS.find((h) => h.id === id)!;
    return route.fulfill({ json: { review: `review-${id}`, action: { host_id: id, host: host.name, uninstall: true } } });
  });
  const name = (id: string): string => HOSTS.find((host) => host.id === id)!.name;
  await routeHostApproval(page, name, async (id) => {
    calls.push(`approved:${id}`);
    if (options.held) await gate;
    gone.add(id);
    push?.();
    return { state: "removed", host_id: id, host_cleanup: "done", message: `${name(id)} was removed.` };
  }, (id) => calls.push(`finish:${id}`), (id) => calls.push(`refused:${id}`));
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    socket.onMessage((message) => {
      if (typeof message !== "string") {
        const { frame } = decodeMuxedFrame(message);
        if (frame.type === "Subscribe" && JSON.parse(new TextDecoder().decode(frame.filterJson)).topic === "remote.hosts") {
          push = () => socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Event", subId: frame.subId, eventJson: new TextEncoder().encode('{"type":"changed"}') })));
          return;
        }
        if (frame.type === "Call" && frame.actionId === "remote.host.list") {
          const hosts = HOSTS.filter((h) => !gone.has(h.id)).map((h) => ({ id: h.id, name: h.name, online: false }));
          socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Result", callId: frame.callId, ok: true, json: new TextEncoder().encode(JSON.stringify({ hosts, next: null })) })));
          return;
        }
      }
      server.send(message);
    });
    server.onMessage((message) => socket.send(message));
  });
  const metadata = page.waitForResponse((response) => response.url().endsWith("/remote/hosts/actions"));
  await page.goto(`/?mock=1&proto=product&fresh=1&bg=none&theme=${options.theme}`);
  await (await metadata).finished();
  await expect.poll(() => Boolean(push)).toBe(true);
  return { calls, release };
}

/** Picks "Remove host: <name>" in the palette. */
async function pick(page: Page, name: string): Promise<void> {
  page.on("console", (m) => { if (m.text().startsWith("DBGHOSTS")) console.log(m.text()); });
  // The previous card and palette must be fully gone first: a shortcut pressed while they are still closing is lost, and the
  // next card then never opens (seen once in sixteen runs). Wait for that real state, then for the palette to be open.
  await expect(page.getByRole("button", { name: "Remove", exact: true })).toHaveCount(0);
  await expect(page.locator("#palette-input")).toBeHidden();
  await page.keyboard.press("Control+Shift+KeyK");
  await expect(page.locator("#palette-input")).toBeVisible();
  await page.locator("#palette-input").fill(`Remove host: ${name}`);
  await page.locator("#palette-input").fill(""); await page.waitForTimeout(1500); console.log("DBGPAL", JSON.stringify(await page.evaluate(() => ({ ds: { ...document.body.dataset }, url: location.href, rows: [...document.querySelectorAll("#palette [role=option]")].map((n) => n.textContent) }))));
  await page.getByRole("option").filter({ hasText: `Remove host: ${name}` }).click();
}

/** Picks the host and confirms the card that asks first. */
async function remove(page: Page, name: string): Promise<void> {
  await pick(page, name);
  await page.getByRole("button", { name: "Remove", exact: true }).click();
}

for (const [width, theme] of [[1440, "ink"], [1440, "paper"], [393, "ink"], [393, "paper"]] as const) {
  test.describe(`parallel removal at ${width} ${theme}`, () => {
    test.use({ viewport: { width, height: width < 500 ? 852 : 900 }, deviceScaleFactor: width < 500 ? 3 : 2, hasTouch: width < 500, isMobile: width < 500 });

    /** The owner's report: a second host's removal must start while the first is still waiting on its answer. */
    test("two hosts are removed at the same time and each says so once", async ({ page }) => {
      const fixture = await open(page, { held: true, theme });
      await remove(page, HOSTS[0].name);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect.poll(() => fixture.calls).toContain(`approved:${HOSTS[0].id}`);
      await remove(page, HOSTS[1].name);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect.poll(() => fixture.calls).toContain(`approved:${HOSTS[1].id}`);
      await expect(page.locator(".ui-toast").filter({ hasText: "still running" })).toHaveCount(0);
      fixture.release();
      for (const host of HOSTS) await expect(page.locator(".ui-toast").filter({ hasText: `${host.name} was removed.` })).toHaveCount(1);
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("parallel-removal", `${width}-${theme}-two-done.png`) });
    });

    /** The same host is never reviewed twice while its removal is running, and the person is told why. */
    test("the same host cannot be removed twice at once", async ({ page }) => {
      const fixture = await open(page, { held: true, theme });
      await remove(page, HOSTS[0].name);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect.poll(() => fixture.calls).toContain(`approved:${HOSTS[0].id}`);
      // The refusal comes before any card: the person is told at once, and nothing is sent.
      await pick(page, HOSTS[0].name);
      await expect(page.locator(".ui-toast").filter({ hasText: `${HOSTS[0].name} is already being removed.` })).toBeVisible();
      expect(fixture.calls.filter((call) => call === `start:${HOSTS[0].id}`)).toHaveLength(1);
      fixture.release();
    });

    /** When the server's own limit of eight is reached it answers 429, and the person is told to wait, not to sign in again. */
    test("a full server asks the person to wait", async ({ page }) => {
      await open(page, { theme });
      await page.unroute("**/remote/hosts/remove/start");
      await page.route("**/remote/hosts/remove/start", (route) => route.fulfill({ status: 429 }));
      await remove(page, HOSTS[0].name);
      await expect(page.locator(".ui-toast").filter({ hasText: "Too many host removals are running at once. Wait a moment, then try again." })).toBeVisible();
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("parallel-removal", `${width}-${theme}-server-full.png`) });
    });

    /** Refusing one request does not grant a different host its approval. */
    test("two reviewed removals need separate taps", async ({ page }) => {
      const fixture = await open(page, { theme });
      await remove(page, HOSTS[0].name);
      await page.getByRole("button", { name: "Keep host", exact: true }).click();
      await expect(page.locator(".ui-toast").filter({ hasText: "Host removal was refused." })).toBeVisible();
      await remove(page, HOSTS[1].name);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect(page.locator(".ui-toast").filter({ hasText: `${HOSTS[1].name} was removed.` })).toHaveCount(1);
      expect(fixture.calls.filter((call) => call.startsWith("approved:"))).toEqual([`approved:${HOSTS[1].id}`]);
    });
  });
}

test("a cancelled system passkey prompt releases the exact removal", async ({ page }) => {
  const fixture = await open(page, { theme: "ink" });
  // The platform rejects a cancelled request with NotAllowedError.
  await page.evaluate(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = () => {
      navigator.credentials.get = get;
      return Promise.reject(new DOMException("Cancelled by the test", "NotAllowedError"));
    };
  });
  const host = HOSTS[0];
  await remove(page, host.name);
  await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
  await expect.poll(() => fixture.calls).toContain(`refused:${host.id}`);
  await remove(page, host.name);
  await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
  await expect.poll(() => fixture.calls).toContain(`approved:${host.id}`);
});

test("overlapping preparations settle both host confirmations", async ({ page }) => {
  const fixture = await open(page, { theme: "ink" });
  const waiting: (() => void)[] = [];
  await page.route("**/auth/action-approve-start", async (route) => {
    await new Promise<void>((resolve) => waiting.push(resolve));
    await route.fallback();
  });
  await remove(page, HOSTS[0].name);
  await expect.poll(() => waiting.length).toBe(1);
  await remove(page, HOSTS[1].name);
  await expect.poll(() => waiting.length).toBe(2);
  waiting[0]!();
  await expect(page.getByText(`Remove ${HOSTS[0].name}?`, { exact: true })).toBeVisible();
  waiting[1]!();
  const prompt = page.getByRole("dialog", { name: `Remove ${HOSTS[1].name}?`, exact: true });
  await prompt.getByRole("button", { name: "Keep host", exact: true }).click();
  for (const host of HOSTS) await expect.poll(() => fixture.calls).toContain(`refused:${host.id}`);
});

test("a lost Finish waits for the same committed removal receipt", async ({ page }) => {
  const fixture = await open(page, { held: true, theme: "ink" });
  const host = HOSTS[0];
  let releaseReceipt!: () => void;
  const committed = new Promise<void>((resolve) => { releaseReceipt = resolve; });
  let removedRequest: string | undefined;
  await page.route("**/auth/action-approve-finish", async (route) => {
    removedRequest = (route.request().postDataJSON() as { token: string }).token;
    await route.abort("connectionclosed");
  });
  let waitCount = 0;
  await page.route("**/auth/action-approval-result", async (route) => {
    const request = route.request().postDataJSON() as { token: string; wait?: boolean };
    expect(request.token).toEqual(removedRequest);
    fixture.calls.push(request.wait ? "wait-for-receipt" : "read-receipt");
    if (!request.wait) return route.fulfill({ json: { state: "pending" } });
    waitCount += 1;
    // First 15 s server wait returns pending; browser re-requests while visible and stops on done.
    if (waitCount === 1) return route.fulfill({ json: { state: "pending" } });
    await committed;
    return route.fulfill({ json: {
      state: "done", action: "remote.host.remove", target: host.id, outcome: "success", audit_id: 123,
    } });
  });
  await remove(page, host.name);
  await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
  await expect.poll(() => waitCount).toBe(2);
  const message = page.locator(".ui-toast").filter({ hasText: "Access revoked. Refresh the host list to check cleanup." });
  await expect(message).toHaveCount(0);
  releaseReceipt();
  await expect(message).toHaveCount(1);
  expect(waitCount).toBe(2);
});
