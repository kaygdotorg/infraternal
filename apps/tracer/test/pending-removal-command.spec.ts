/** Pending removal keeps its ownership-checked uninstall command available to people. */
import { addHostApprovalPasskey, routeHostApproval } from "./host-approval-fixture";
import { expect, test, type Page } from "playwright/test";
import { decodeMuxedFrame, encodeMuxedFrame } from "../../../packages/protocol/src/codec";
import { tracerEvidencePath } from "./evidence-path";

/**
 * Remove the offline fixture host through the real palette, with the server answering `pending` and the given
 * `host_cleanup`. Returns the manual command the answer carries.
 */
async function removeOffline(
  page: Page,
  hostCleanup: "unreachable" | "pending" | "refused",
  holdApproval = false,
  repeat = false,
  upInstall = false,
): Promise<string> {
  await page.request.post("/__mock/reset");
  const id = "11111111-2222-3333-4444-555555555555";
  const name = upInstall ? "mbp" : "offline-worker";
  const manual = `/usr/local/bin/infraternal --bootstrap-uninstall ${id.replaceAll("-", "")}`;
  let pending = false;
  let finishes = 0;
  await addHostApprovalPasskey(page);
  let push: (() => void) | undefined;
  await page.route("**/remote/hosts/actions", route => route.fulfill({ json: { id: "remote.host.remove", label: "Remove host" } }));
  await page.route("**/remote/hosts/remove/start", route => route.fulfill({
    json: { review: "fixture-review", action: { host_id: id, host: name, uninstall: true } },
  }));
  await routeHostApproval(page, () => name, () => {
    finishes += 1;
    // Keep the first browser stale only when the case needs to repeat it.
    if (!repeat || finishes > 1) {
      pending = true;
      push?.();
    }
    return { state: "pending", host_id: id, host_cleanup: hostCleanup, up_install: upInstall,
      message: hostCleanup === "refused" ? `Access revoked for ${name}. The host replied but could not uninstall infraternal. Run the uninstall command on ${name}.` : upInstall ? "Access revoked for mbp. Already uninstalled infraternal? Choose Forget. If it's still installed, run infraternal uninstall --agent on mbp." : "offline-worker: revoked, cleanup pending.",
      manual: upInstall ? null : manual };
  });
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, socket => {
    const server = socket.connectToServer();
    socket.onMessage(message => {
      if (typeof message !== "string") {
        const { frame } = decodeMuxedFrame(message);
        if (frame.type === "Subscribe" && JSON.parse(new TextDecoder().decode(frame.filterJson)).topic === "remote.hosts") {
          push = () => socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Event", subId: frame.subId, eventJson: new TextEncoder().encode('{"type":"changed"}') })));
          return;
        }
        if (frame.type === "Call" && frame.actionId === "remote.host.list") {
          socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Result", callId: frame.callId, ok: true, json: new TextEncoder().encode(JSON.stringify({ hosts: [{ id, name, online: false, ...(pending ? { state: "pending" } : {}) }], next: null })) })));
          return;
        }
      }
      server.send(message);
    });
    server.onMessage(message => socket.send(message));
  });
  const metadata = page.waitForResponse(response => response.url().endsWith("/remote/hosts/actions"));
  await page.goto("/?mock=1&proto=product&fresh=1&bg=none");
  await (await metadata).finished();
  await expect.poll(() => Boolean(push)).toBe(true);
  // The palette's host rows belong to the shell, so it must be up (and the hosts listed in it) before the palette opens.
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 20_000 });
  await page.keyboard.press("Control+Shift+K");
  await page.locator("#palette-input").fill(`Remove device: ${name}`);
  await page.getByRole("option").filter({ hasText: `Remove device: ${name}` }).click();
  await page.getByRole("button", { name: "Remove", exact: true }).click();
  if (!holdApproval) await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
  if (repeat) {
    const pendingToast = page.locator(".ui-toast").filter({ hasText: "uninstalls infraternal as soon as it connects" });
    await expect(pendingToast.first()).toBeVisible();
    await pendingToast.first().getByRole("button", { name: "Dismiss" }).click();
    await expect(pendingToast).toHaveCount(0);
    await page.keyboard.press("Control+Shift+K");
    await expect(page.locator("#palette-input")).toBeVisible();
    await page.locator("#palette-input").fill(`Remove device: ${name}`);
    await page.getByRole("option").filter({ hasText: `Remove device: ${name}` }).click();
    const repeatedResponse = page.waitForResponse(response => response.url().endsWith("/auth/action-approve-finish"));
    await page.getByRole("button", { name: "Remove", exact: true }).click();
    await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
    const response = await repeatedResponse;
    expect(response.status()).toBe(200);
    expect(finishes).toBe(2);
    const repeated = pendingToast.last();
    await expect(repeated).toBeVisible();
    await expect(repeated).toHaveAttribute("data-icon", "true");
    await expect(repeated).not.toHaveAttribute("data-tone", "error");
    await expect(repeated.getByRole("button", { name: "Copy command", exact: true })).toBeVisible();
    await expect(page.locator(".ui-toast[data-tone=error]")).toHaveCount(0);
  }
  return manual;
}

/** Pasting an approval fragment into an open product tab reaches the same review. */
test("approval link opens the review in an existing tab", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.route("**/auth/action-approval-review", route => route.fulfill({ json: {
    request: "fixture-binding", user_id: "fixture-owner", requester: "Fixture owner", device: "Fixture CLI",
    reported_surface: "cli", observed_source: null, user_code: "FIXTURE1", expires: 2_000_000_000,
    action: { kind: "remote.host.remove", host: "fixture-worker", effect: "The host loses access." },
  } }));
  await page.route("**/auth/action-approve-start", route => route.fulfill({ json: {
    ceremony: "fixture-ceremony", options: { publicKey: { challenge: "AQID", rpId: "localhost" } },
  } }));
  await page.goto("/?mock=1&proto=product&fresh=1&bg=none");
  await expect(page.locator(".sh-root")).toBeVisible();
  await page.evaluate(() => { location.hash = `action-approval=${"A".repeat(43)}`; });
  await expect(page.getByRole("heading", { name: "Remove fixture-worker?" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm with passkey" })).toBeVisible();
  expect(await page.evaluate(() => location.hash)).toBe("");
});

for (const width of [1440, 393]) {
  test.describe(`pending command at ${width}`, () => {
    test.use({ viewport: { width, height: width < 500 ? 852 : 900 }, deviceScaleFactor: width < 500 ? 3 : 2, hasTouch: width < 500, isMobile: width < 500, permissions: ["clipboard-read", "clipboard-write"] });
    /** D427 requires the named exact action even inside the admin window. */
    test("reviewed removal offers a passkey tap without asking to sign in", async ({ page }) => {
      await removeOffline(page, "pending", true);
      await expect(page.getByRole("button", { name: "Confirm with passkey", exact: true })).toBeVisible();
      const prompt = page.locator('.ui-confirm-tip[data-open="true"]');
      await expect(prompt).toContainText("Its infraternal agent, service and data are removed.");
      const edges = await prompt.evaluate(element => {
        const title = element.querySelector(".ui-confirm-tip-message")!.getBoundingClientRect();
        const effect = element.querySelector(".ui-confirm-tip-detail")!.getBoundingClientRect();
        const yes = element.querySelector(".ui-confirm-yes")!.getBoundingClientRect();
        const no = element.querySelector(".ui-confirm-no")!.getBoundingClientRect();
        return { title: title.left, effect: effect.left, yes: yes.top + yes.height / 2, no: no.top + no.height / 2 };
      });
      expect(Math.abs(edges.title - edges.effect)).toBeLessThanOrEqual(0.5);
      expect(Math.abs(edges.yes - edges.no)).toBeLessThanOrEqual(0.5);
      await expect(page.locator(".ui-toast").filter({ hasText: "Sign in again" })).toHaveCount(0);
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("removal-passkey", `${width}-prompt.png`) });
    });
    /** A platform credential request made from the confirmation click continues the same removal (#498). */
    test("passkey tap continues removal with a fresh user gesture", async ({ page }) => {
      await page.addInitScript(() => {
        const get = navigator.credentials.get.bind(navigator.credentials);
        navigator.credentials.get = options => {
          (window as unknown as { passkeyActivation: boolean }).passkeyActivation = navigator.userActivation.isActive;
          return get(options);
        };
      });
      await removeOffline(page, "pending", true);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect(page.locator(".ui-toast").filter({ hasText: "uninstalls infraternal as soon as it connects" })).toBeVisible();
      expect(await page.evaluate(() => (window as unknown as { passkeyActivation: boolean }).passkeyActivation)).toBe(true);
    });
    /** Dismissing the tap leaves the host alone and explains the cancellation (#498). */
    test("refusing the exact approval keeps the host", async ({ page }) => {
      await removeOffline(page, "pending", true);
      await page.getByRole("button", { name: "Keep device", exact: true }).click();
      await expect(page.locator(".ui-toast").filter({ hasText: "Device removal was refused." })).toBeVisible();
    });
    /** A cancelled platform prompt sends no proof and never retries the removal (#498). */
    test("cancelled platform prompt leaves removal untouched", async ({ page }) => {
      let renewals = 0;
      let removals = 0;
      page.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path === "/auth/action-approve-finish") renewals += 1;
        if (path === "/remote/hosts/remove/finish") removals += 1;
      });
      await page.addInitScript(() => {
        navigator.credentials.get = () => Promise.reject(new DOMException("cancelled", "NotAllowedError"));
      });
      await removeOffline(page, "pending", true);
      await page.getByRole("button", { name: "Confirm with passkey", exact: true }).click();
      await expect(page.locator(".ui-toast").filter({ hasText: "Passkey confirmation was cancelled or timed out." })).toBeVisible();
      expect(renewals).toBe(0);
      expect(removals).toBe(1);
    });
    /** A Mac already uninstalled through an older CLI gets its name and the next action. */
    test("offline up install offers Forget in plain words", async ({ page }) => {
      await removeOffline(page, "pending", false, false, true);
      const toast = page.locator(".ui-toast").filter({ hasText: "Access revoked for mbp." });
      await expect(toast.locator(".ui-toast-message")).toHaveText("Access revoked for mbp. Already uninstalled infraternal? Choose Forget. If it's still installed, run infraternal uninstall --agent on mbp.");
      await expect(toast).toHaveAttribute("data-icon", "true");
      await expect(toast.getByRole("button", { name: "Copy command" })).toHaveCount(0);
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("pending-up", `${width}.png`) });
    });
    /** The real production toast copies the command without withdrawing the pending host. */
    test("pending removal offers Copy command", async ({ page }) => {
      const manual = await removeOffline(page, "unreachable");
      await expect(page.locator(".ui-toast-message").filter({ hasText: "revoked, cleanup pending" })).toBeVisible();
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("pending-command", `${width}-before-copy.png`) });
      const copy = page.getByRole("button", { name: "Copy command", exact: true });
      await expect(copy).toBeVisible();
      const toast = copy.locator("..").locator("..");
      await expect(toast).toContainText("pending");
      const boxes = await toast.evaluate(element => {
        const button = element.querySelector(".ui-toast-action")!.getBoundingClientRect();
        const close = element.querySelector(".ui-toast-close")!.getBoundingClientRect();
        const parent = element.getBoundingClientRect();
        return { closeRight: close.right, buttonLeft: button.left, buttonRight: button.right, parentLeft: parent.left, parentRight: parent.right };
      });
      expect(boxes.buttonLeft).toBeGreaterThanOrEqual(boxes.parentLeft - 0.5);
      expect(boxes.buttonRight).toBeLessThanOrEqual(boxes.parentRight + 0.5);
      expect(Math.abs(boxes.buttonRight - boxes.closeRight), "toast actions share the trailing edge").toBeLessThanOrEqual(0.5);
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("pending-command", `${width}.png`) });
      await page.evaluate(() => navigator.clipboard.writeText("fixture-before-copy"));
      await copy.click();
      // The confirmation follows the write promise; read only after that event.
      await expect(page.getByText("Command copied. Run it on offline-worker.")).toBeVisible();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(manual);
      await page.keyboard.press("Control+Shift+K");
      await page.locator("#palette-input").fill("offline-worker");
      await expect(page.getByRole("option").filter({ hasText: "offline-worker" })).toContainText("removal pending");
    });
    /** A pending uninstall is waiting, not done: the toast shows the info mark, never the success tick (#409). */
    test("pending uninstall toast is neutral", async ({ page }) => {
      await removeOffline(page, "pending");
      const toast = page.locator(".ui-toast").filter({ hasText: "uninstalls infraternal as soon as it connects" });
      await expect(toast).toBeVisible();
      await expect(toast).toHaveAttribute("data-icon", "true");
      await expect(toast).not.toHaveAttribute("data-tone", "error");
      await expect(toast.locator(".ui-toast-glyph")).toBeVisible();
      await expect(toast.locator(".ui-toast-glyph svg path")).toHaveAttribute("d", "M12 11v5M12 7.8v.01");
      await expect(toast.locator(".ui-toast-marker")).toBeHidden();
      await expect(toast.getByRole("button", { name: "Copy command", exact: true })).toBeVisible();
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("pending-command", `${width}-neutral.png`) });
    });
    /** Repeating a durable offline removal stays pending and keeps the same checked uninstall command (#483). */
    test("repeating a pending removal stays informational, not an error", async ({ page }) => {
      const manual = await removeOffline(page, "pending", false, true);
      const repeated = page.locator(".ui-toast").filter({ hasText: "uninstalls infraternal as soon as it connects" }).last();
      await expect(repeated.getByRole("button", { name: "Copy command", exact: true })).toBeVisible();
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("pending-repeat", `${width}.png`) });
      await repeated.getByRole("button", { name: "Copy command", exact: true }).click();
      await expect(page.getByText("Command copied. Run it on offline-worker.")).toBeVisible();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(manual);
      await page.keyboard.press("Control+Shift+K");
      await page.locator("#palette-input").fill("offline-worker");
      await expect(page.getByRole("option").filter({ hasText: "offline-worker" })).toContainText("removal pending");
      expect(manual).toBe(`/usr/local/bin/infraternal --bootstrap-uninstall ${"11111111-2222-3333-4444-555555555555".replaceAll("-", "")}`);
    });
    /** A connected refusal and its local recovery action are visible together. */
    test("a refused uninstall explains what happened and keeps Copy command", async ({ page }) => {
      await removeOffline(page, "refused");
      const toast = page.locator(".ui-toast").filter({ hasText: "The host replied but could not uninstall infraternal." });
      await expect(toast).toBeVisible();
      await expect(toast).toHaveAttribute("data-tone", "error");
      await expect(toast.getByRole("button", { name: "Copy command", exact: true })).toBeVisible();
      await page.screenshot({ animations: "disabled", path: tracerEvidencePath("refused-removal", `${width}.png`) });
    });
  });
}
