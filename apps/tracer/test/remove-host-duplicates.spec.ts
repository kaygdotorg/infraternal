// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Duplicate host names in the Remove host and Open shell palettes (#628).
 *
 * Verifies on the real production build at desktop (1440x900) and phone (393x852) in both Ink and Paper themes that:
 * 1. Five enrollments sharing one hostname show distinct, readable hints (online/offline, last seen/added, OS, mode,
 *    and a short ID suffix only on the two rows whose observable facts still match).
 * 2. Every row's hint stays visible and unclipped on phone width, left-aligned with its label (±0.5 px) and with its
 *    icon centred on the first line's text (±0.5 px).
 * 3. Choosing a specific row targets that exact enrollment's UUID.
 */
import { expect, test, type Page } from "playwright/test";
import { decodeMuxedFrame, encodeMuxedFrame } from "../../../packages/protocol/src/codec";
import { routeHostApproval } from "./host-approval-fixture";
import { tracerEvidencePath } from "./evidence-path";

/** Shared hostname repeated across all five fixture enrollments (#628). */
const HOST_NAME = "infraternal-macos-01-std";
/** UUID of the specific offline enrollment selected to verify exact row targeting. */
const TARGET_ID = "22222222-2222-4333-8444-555555555552";

/** Builds five enrollments sharing one hostname, with two colliding rows to exercise the last-resort ID suffix. */
function duplicateFixtureHosts(): Record<string, unknown>[] {
  const now = Math.floor(Date.now() / 1000);
  return [
    { id: "11111111-2222-4333-8444-555555555551", name: HOST_NAME, os: "macOS", mode: "rootless", online: true, added_at: now - 300 },
    { id: TARGET_ID, name: HOST_NAME, os: "macOS", mode: "rootless", online: false, last_seen: now - 2 * 3600, added_at: now - 86400 },
    { id: "33333333-2222-4333-8444-555555555553", name: HOST_NAME, os: "macOS", mode: "rootful", online: false, last_seen: now - 86400, added_at: now - 2 * 86400 },
    { id: "44444444-2222-4333-8444-555555555554", name: HOST_NAME, os: "macOS", mode: "rootless", online: false, added_at: now - 3 * 86400 },
    { id: "55555555-2222-4333-8444-555555555555", name: HOST_NAME, os: "macOS", mode: "rootless", online: false, added_at: now - 3 * 86400 },
  ];
}

/** Opens the production tracer with the five duplicate enrollments intercepted on `remote.host.list`. */
async function openWithDuplicates(page: Page, theme: "ink" | "paper"): Promise<{ startedIds: string[] }> {
  await page.request.post("/__mock/reset");
  const hosts = duplicateFixtureHosts();
  const startedIds: string[] = [];
  let subscribed = false;

  await page.route("**/remote/hosts/actions", (route) => route.fulfill({ json: { id: "remote.host.remove", label: "Remove host" } }));
  await page.route("**/remote/hosts/remove/start", async (route) => {
    const body = route.request().postDataJSON() as { host_id?: string };
    if (body.host_id) startedIds.push(body.host_id);
    await route.fulfill({ json: { review: "fixture-review", action: { host_id: body.host_id ?? "", host: HOST_NAME, uninstall: true } } });
  });
  await routeHostApproval(page, () => HOST_NAME, host => ({
    state: "removed", host_id: host, host_cleanup: "confirmed", message: `${HOST_NAME} was removed.`,
  }));
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    socket.onMessage((message) => {
      if (typeof message !== "string") {
        const { frame } = decodeMuxedFrame(message);
        if (frame.type === "Subscribe" && JSON.parse(new TextDecoder().decode(frame.filterJson)).topic === "remote.hosts") {
          subscribed = true;
          return;
        }
        if (frame.type === "Call" && frame.actionId === "remote.host.list") {
          socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Result", callId: frame.callId, ok: true, json: new TextEncoder().encode(JSON.stringify({ hosts, next: null })) })));
          return;
        }
      }
      server.send(message);
    });
    server.onMessage((message) => socket.send(message));
  });

  const actions = page.waitForResponse((response) => response.url().endsWith("/remote/hosts/actions"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}&bg=none`);
  await (await actions).finished();
  // The palette's host rows belong to the shell, so it must be up (and the hosts listed in it) before the palette opens.
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 20_000 });

  await expect.poll(() => subscribed).toBe(true);
  return { startedIds };
}

for (const size of [
  { name: "1440x900", width: 1440, height: 900, touch: false },
  { name: "393x852", width: 393, height: 852, touch: true },
] as const) {
  for (const theme of ["ink", "paper"] as const) {
    test.describe(`${size.name} ${theme}`, () => {
      test.use({
        viewport: { width: size.width, height: size.height },
        deviceScaleFactor: size.touch ? 3 : 2,
        hasTouch: size.touch,
        isMobile: size.touch,
      });

      test("Remove host and Open shell rows are distinguishable, aligned and readable", async ({ page }) => {
        const { startedIds } = await openWithDuplicates(page, theme);
        await page.keyboard.press("Control+Shift+K");
        const input = page.locator("#palette-input");
        await expect(input).toBeVisible();
        await input.fill(`Remove host: ${HOST_NAME}`);

        const rows = page.locator('#palette-results .result[data-action^="canvas:removehost:"]');
        await expect(rows).toHaveCount(5);

        const metrics = await rows.evaluateAll((nodes) => {
          const paletteBox = document.getElementById("palette")!.getBoundingClientRect();
          return nodes.map((node) => {
            const icon = node.querySelector<HTMLElement>(".result-icon")!.getBoundingClientRect();
            const label = node.querySelector<HTMLElement>(".result-label")!;
            const hint = node.querySelector<HTMLElement>(".result-hint")!;
            const labelBox = label.getBoundingClientRect();
            const hintBox = hint.getBoundingClientRect();
            return {
              action: (node as HTMLElement).dataset.action ?? "",
              label: label.textContent ?? "",
              hint: hint.textContent ?? "",
              hintVisible: hintBox.width > 10 && hintBox.height > 8 && hintBox.right <= paletteBox.right + 0.5,
              hintClipped: hint.scrollWidth > hint.clientWidth + 1,
              leftDelta: Math.abs(labelBox.left - hintBox.left),
              iconCentreDelta: Math.abs((icon.top + icon.height / 2) - (labelBox.top + labelBox.height / 2)),
            };
          });
        });

        // All 5 rows have distinct hints; IDs appear only on the two colliding rows.
        expect(new Set(metrics.map((m) => m.hint)).size).toBe(5);
        expect(metrics[0]?.hint).toBe("online · added 5m ago · macOS · user");
        expect(metrics[1]?.hint).toBe("offline · seen 2h ago · macOS · user");
        expect(metrics[2]?.hint).toBe("offline · seen 1d ago · macOS · system");
        expect(metrics[3]?.hint).toBe("offline · added 3d ago · macOS · user · 444444");
        expect(metrics[4]?.hint).toBe("offline · added 3d ago · macOS · user · 555555");

        for (const m of metrics) {
          expect(m.hintVisible, `${m.action} hint visible`).toBe(true);
          expect(m.hintClipped, `${m.action} hint not clipped`).toBe(false);
          expect(m.leftDelta, `${m.action} hint shares label left edge`).toBeLessThanOrEqual(0.5);
          expect(m.iconCentreDelta, `${m.action} icon centred on label`).toBeLessThanOrEqual(0.5);
        }

        await page.screenshot({
          animations: "disabled",
          path: tracerEvidencePath("remove-host-duplicates", `after-remove-${size.name}-${theme}.png`),
        });

        // Open shell rows also expose online/offline and distinguishing metadata at phone width.
        await input.fill(`Open shell on ${HOST_NAME}`);
        const shellRows = page.locator('#palette-results .result[data-action^="canvas:open:"]');
        await expect(shellRows).toHaveCount(5);
        const shellHints = await shellRows.locator(".result-hint").allTextContents();
        expect(new Set(shellHints).size).toBe(5);
        expect(shellHints[0]).toContain("online");
        expect(shellHints[1]).toContain("offline");

        // Selecting a specific Remove host row targets its exact UUID.
        await input.fill(`Remove host: ${HOST_NAME}`);
        await page.locator(`#palette-results .result[data-action="canvas:removehost:${TARGET_ID}"]`).click();
        await page.getByRole("button", { name: "Remove", exact: true }).click();
        await expect.poll(() => startedIds).toEqual([TARGET_ID]);
      });
    });
  }
}
