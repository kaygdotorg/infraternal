/**
 * Each window's machine details describe the window's own host (#410): the server's window shows the server's machine and an
 * added host's window shows that host's system, CPU, address and kind. An offline host says so in plain words and never shows the
 * server's machine in its place. The server's replies come from the socket interceptor below (the test double has no remote
 * agents); the real-server run with a real added host is a separate job step. Screenshots (1440x900 and 393x852, ink and
 * paper) go to the external evidence directory.
 */
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { machinePill } from "./phone-controls";
import { decodeMuxedFrame, encodeMuxedFrame } from "../../../packages/protocol/src/codec";
import { tracerEvidencePath } from "./evidence-path";

/** How long to wait for a panel value that arrives from the (intercepted) socket. */
const slow = { timeout: 40_000 };
/** Where the captures go: the external evidence directory, never the checkout. */
const OUT = tracerEvidencePath("host-details-410");
/** The admitted id of the one added host in this spec. */
const WORKER_ID = "22222222-3333-4444-8555-666666666666";
/** Encodes a JSON reply body for a Result frame. */
const reply = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
/** A real `mesh.status` shape for a running userspace filter with no optional kernel guard installed. */
const MESH_STATUS = {
  state: "On",
  enforcement: "userspace",
  kernel_guard: {
    state: "missing",
    missing: [
      "mesh-address anti-spoofing on non-mesh interfaces",
      "forwarding drops",
      "public TCP/80 and TCP/443 gate",
    ],
    detail: "nft at /nix/store/j480-test-nft/bin/nft is not installed",
  },
};
/** What the server's own agent reports: the machine the panel must show only for the server's own windows. */
const SERVER_FACTS = { os: "AlmaLinux", version: "10.2", kernel: "6.12.0-124", architecture: "x86_64", cpuModel: "Intel N100", logicalCpus: 4, executionUid: 0, mode: "embedded", engines: [] };
/** What the added host's agent reports: different in system, CPU, architecture and kind from the server's. */
const WORKER_FACTS = { os: "Debian GNU/Linux", version: "13", kernel: "6.12.57", architecture: "aarch64", cpuModel: "Neoverse N1", logicalCpus: 8, executionUid: 1000, mode: "remote", engines: ["Podman"], shell: "/home/operator/.local/share/infraternal/shells/bash" };
/** The two review sizes: a desktop and a phone (name, viewport, pixel ratio). */
const SIZES = [["desktop", { width: 1440, height: 900 }, 1], ["phone", { width: 393, height: 852 }, 2]] as const;

/** Answers host-fact, host-list, and local mesh-status calls without a remote agent in the test double. */
async function serve(page: Page, worker: { online: boolean }): Promise<{ asked: string[] }> {
  const asked: string[] = [];
  await page.routeWebSocket(/\/v1\/ws(?:\?|$)/, (socket) => {
    const server = socket.connectToServer();
    const send = (callId: number, ok: boolean, value: unknown) => socket.send(Buffer.from(encodeMuxedFrame(0, { type: "Result", callId, ok, json: reply(value) })));
    socket.onMessage((message) => {
      if (typeof message === "string") { server.send(message); return; }
      const { frame } = decodeMuxedFrame(message);
      if (frame.type === "Call" && frame.actionId === "mesh.status") { asked.push("mesh.status"); send(frame.callId, true, MESH_STATUS); return; }
      if (frame.type === "Call" && frame.actionId === "host.facts.read") { asked.push("host.facts.read"); send(frame.callId, true, SERVER_FACTS); return; }
      if (frame.type === "Call" && frame.actionId === "remote.host.facts") {
        asked.push(`remote.host.facts ${JSON.parse(new TextDecoder().decode(frame.inputJson)).host_id}`);
        if (worker.online) send(frame.callId, true, WORKER_FACTS); else send(frame.callId, false, { error: "host offline" });
        return;
      }
      if (frame.type === "Call" && frame.actionId === "remote.host.list") {
        send(frame.callId, true, { hosts: [{ id: WORKER_ID, name: "worker", user: "operator", os: "Debian GNU/Linux", address: "ssh.kayg.org", online: worker.online }], next: null });
        return;
      }
      // The test double closes the socket on a session open for a host it does not know, which would hide every later read.
      if (frame.type === "Call" && frame.actionId === "ssh.session.open") { send(frame.callId, false, { error: "unavailable" }); return; }
      server.send(message);
    });
    server.onMessage((message) => socket.send(message));
  });
  return { asked };
}

/** Lets the popover finish opening so the capture shows its settled frame, not the growth animation. */
async function settle(page: Page): Promise<void> {
  // sleep: the popover grows for about 300 ms; the capture is evidence for a human, not an assertion
  await page.waitForTimeout(700);
}

/** The value beside `key` in the open popover. */
const value = (page: Page, key: string) => page.locator(".canvas-popover .ui-kv-key", { hasText: new RegExp(`^${key}$`) }).locator("xpath=..").locator(".ui-kv-value");

/** Each detail row aligns to both edges when it fits, or to the label's edge when the value stacks. */
async function checkAlignment(page: Page): Promise<void> {
  const edges = await page.locator(".canvas-popover .ui-kv-row").evaluateAll((rows) => rows.flatMap((row) => {
    const bounds = row.getBoundingClientRect();
    const key = row.querySelector(".ui-kv-key")?.getBoundingClientRect();
    const value = row.querySelector(".ui-kv-value")?.getBoundingClientRect();
    if (!key || !value || !bounds.width) return [];
    return [{ key: key.left - bounds.left,
      value: value.top >= key.bottom ? value.left - key.left : bounds.right - value.right }];
  }));
  expect(edges.length).toBeGreaterThan(1);
  for (const edge of edges) {
    expect(Math.abs(edge.key)).toBeLessThanOrEqual(0.5);
    expect(Math.abs(edge.value)).toBeLessThanOrEqual(0.5);
  }
}

/** Keeps every value whole within words and keeps short values on one line. */
async function checkValueWrapping(page: Page): Promise<void> {
  const problems = await page.locator(".canvas-popover .ui-kv-row").evaluateAll((rows) => rows.flatMap((row) => {
    const key = row.querySelector(".ui-kv-key")?.textContent?.trim() ?? "";
    const value = row.querySelector<HTMLElement>(".ui-kv-value");
    const run = value?.querySelector<HTMLElement>(".ui-kv-text");
    if (!run) return [];
    const text = run.textContent?.trim() ?? "";
    const found: string[] = [];
    const walker = document.createTreeWalker(run, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode as Text;
      for (const token of node.data.matchAll(/[^\s/\\]+/gu)) {
        const range = document.createRange();
        const start = token.index ?? 0;
        range.setStart(node, start);
        range.setEnd(node, start + token[0].length);
        if (range.getClientRects().length > 1) found.push(`${key}: split “${token[0]}”`);
      }
    }
    if (text.length <= 16 && run.getClientRects().length > 1) found.push(`${key}: short value wraps “${text}”`);
    return found;
  }));
  expect(problems, "Details values must stay whole within words; short values must stay on one line").toEqual([]);
}

/** Opens a shell on the added host through the palette, so its window exists next to the server's. */
async function openWorker(page: Page): Promise<void> {
  await page.keyboard.press("Control+Shift+K");
  await page.locator("#palette-input").fill("Open shell on worker");
  await page.locator("#palette-results [role=option]").filter({ hasText: "Open shell on worker" }).click();
}

/** The window whose pill names `host`. */
const windowOf = (page: Page, host: string) => page.locator(".ui-window").filter({ has: page.locator(".ui-window-host", { hasText: host }) }).first();

for (const [name, viewport, scale] of SIZES) {
  for (const theme of ["ink", "paper"]) {
    test(`machine details name the window's own host: ${name} ${theme}`, async ({ browser }) => {
      test.setTimeout(120_000);
      const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(name === "phone" ? { hasTouch: true, isMobile: true } : {}) });
      const page = await context.newPage();
      const worker = { online: true };
      const { asked } = await serve(page, worker);
      await page.addInitScript(() => localStorage.setItem("tracer.extended-info", "1"));
      await page.request.post("/__mock/reset");
      await page.goto(`/?mock=1&proto=product&fresh=1&bg=none&theme=${theme}`);
      const first = machinePill(page, page.locator(".ui-window").first());
      await expect(first.locator(".ui-window-host")).toHaveText(/\S/, slow);
      const serverHost = (await first.locator(".ui-window-host").innerText()).trim();

      // The server's own window: the server's machine.
      await first.click();
      await expect(value(page, "System")).toHaveText("AlmaLinux 10.2", slow);
      await expect(value(page, "CPU")).toHaveText("4 logical cores · Intel N100");
      await expect(value(page, "Infraternal agent")).toHaveText("Embedded · root");
      await checkValueWrapping(page);
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `server-host-${name}-${theme}.png`) });
      await first.click();
      await expect(page.locator(".canvas-popover")).toHaveCount(0);

      // An added host's window: that host's machine, its address, and its kind.
      await openWorker(page);
      const added = name === "phone" ? page.locator('[data-context-action="host"]').filter({ hasText: "worker" }) : windowOf(page, "worker").locator(".ui-window-pill");
      await added.click();
      await expect(value(page, "System")).toHaveText("Debian GNU/Linux 13", slow);
      await expect(value(page, "CPU")).toHaveText("8 logical cores · Neoverse N1", slow);
      await expect(value(page, "Infraternal agent")).toHaveText("Remote · user", slow);
      await expect(value(page, "Shell")).toHaveText(WORKER_FACTS.shell, slow);
      await expect(value(page, "Shell")).toHaveAttribute("data-copy", WORKER_FACTS.shell);
      await expect(page.locator(".canvas-popover")).not.toContainText("AlmaLinux");
      await expect(page.locator(".canvas-popover")).not.toContainText("Intel N100");
      await checkAlignment(page);
      await checkValueWrapping(page);
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `added-host-${name}-${theme}.png`) });
      await value(page, "Shell").scrollIntoViewIfNeeded();
      await expect(value(page, "Shell")).toBeInViewport();
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `added-host-shell-${name}-${theme}.png`) });
      // D385 puts the host's address in Connection; machine facts remain scoped to the same host across tabs.
      await page.locator(".canvas-popover").getByRole("tab", { name: "Connection" }).click();
      await expect(value(page, "Address")).toHaveText("ssh.kayg.org");
      await expect(page.locator(".canvas-popover").getByRole("tab")).toHaveCount(2);
      await checkValueWrapping(page);
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `added-host-connection-${name}-${theme}.png`) });
      await page.locator(".canvas-popover").getByRole("tab", { name: "Machine" }).click();
      await expect(value(page, "CPU")).toHaveText("8 logical cores · Neoverse N1", slow);
      expect(asked).toContain("host.facts.read");
      expect(asked).toContain(`remote.host.facts ${WORKER_ID}`);
      expect(serverHost).not.toBe("worker");

      // The same host once it goes offline: said in plain words, with nothing from the server in its place.
      await added.click();
      await expect(page.locator(".canvas-popover")).toHaveCount(0);
      worker.online = false;
      await added.click();
      await expect(value(page, "System")).toHaveText("Can't be read while this machine is offline", slow);
      await expect(page.locator(".canvas-popover")).not.toContainText("AlmaLinux");
      await expect(page.locator(".canvas-popover")).not.toContainText("Intel N100");
      await checkAlignment(page);
      await checkValueWrapping(page);
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `added-host-offline-${name}-${theme}.png`) });
      await context.close();
    });
  }
}

for (const [name, viewport, scale] of SIZES) {
  for (const theme of ["ink", "paper"]) {
    test(`server connection details name the missing mesh protections: ${name} ${theme}`, async ({ browser }) => {
      test.setTimeout(120_000);
      const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(name === "phone" ? { hasTouch: true, isMobile: true } : {}) });
      const page = await context.newPage();
      const { asked } = await serve(page, { online: true });
      await page.request.post("/__mock/reset");
      await page.goto(`/?mock=1&proto=product&fresh=1&bg=none&theme=${theme}`);
      const first = machinePill(page, page.locator(".ui-window").first());
      await expect(first.locator(".ui-window-host")).toHaveText(/\S/, slow);
      await first.click();
      await page.locator(".canvas-popover").getByRole("tab", { name: "Connection" }).click();

      await expect(value(page, "Firewall")).toHaveText("On", slow);
      await expect(value(page, "Extra firewall protection")).toHaveText("Off");
      await expect(page.locator(".canvas-popover")).not.toContainText(/userspace packet filter|kernel guard|nft at|anti-spoofing|forwarding drops/i);
      expect(asked).toContain("mesh.status");
      await checkAlignment(page);
      await checkValueWrapping(page);
      await settle(page);
      await page.screenshot({ path: resolve(OUT, `server-mesh-protection-${name}-${theme}.png`) });
      await context.close();
    });
  }
}
