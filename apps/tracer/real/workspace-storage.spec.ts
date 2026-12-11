// SPDX-License-Identifier: AGPL-3.0-only

/** Use the production browser transport and a real PTY for a maximum-size workspace round trip. */
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, test } from "playwright/test";
import type { MuxConnection } from "../src/connection";
import { enrol } from "./layout-devices";
import { watchLayout } from "./layout-observer";
import { startRealServer } from "./server";
import { knownRedUntilFirstAnchor } from "./known-red";

// Terminals need the private path and a first roster anchor (#897); see known-red.ts.
knownRedUntilFirstAnchor();

/** Load the production transport as a test-only module without a product hook. */
const moduleUrl = "/__test-workspace-transport.js";

test("a full-size workspace save and restore leave the real terminal live", async ({ browser }, testInfo) => {
  const connection = fileURLToPath(new URL("../src/connection.ts", import.meta.url));
  const bundle = execFileSync("bun", ["build", "--target=browser", "--format=esm", connection], { encoding: "utf8" });
  const server = await startRealServer();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: "block" });
  try {
    await context.route("**" + moduleUrl, (route) => route.fulfill({ contentType: "text/javascript", body: bundle }));
    const page = watchLayout(await context.newPage());
    await enrol(page, server);
    /** Only the fixture's real attachment supplies a terminal session. */
    const terminal = () => server.bridges.flatMap((bridge) => [...bridge.attached.values()].flat());
    await expect.poll(terminal).not.toHaveLength(0);
    const terminalId = terminal()[0]!;
    const result = await page.evaluate(async ({ moduleUrl, terminalId }) => {
      const { MuxConnection: Connection } = await import(moduleUrl) as { MuxConnection: new () => MuxConnection };
      const writer = new Connection();
      const reader = new Connection();
      try {
        const sessionId = Uint8Array.from(terminalId.match(/../g) ?? [], (byte) => parseInt(byte, 16));
        const decoder = new TextDecoder();
        let text = "";
        let ready!: () => void;
        let output!: () => void;
        const attached = new Promise<void>((resolve) => { ready = resolve; });
        const printed = new Promise<void>((resolve) => { output = resolve; });
        const stream = writer.openStream({
          onSocketOpen() {},
          onWelcome() {
            writer.send(stream, { type: "AttachTerm", sessionId, lastOutSeq: 0n, lastInSeq: 0n });
            writer.send(stream, { type: "Resize", cols: 80, rows: 24, pxW: 800, pxH: 480 });
            writer.send(stream, { type: "Credit", bytes: 256 * 1024 });
          },
          onFrame(frame) {
            if (frame.type === "Output" || frame.type === "Snapshot") {
              ready();
              text = (text + decoder.decode(frame.bytes, { stream: true })).slice(-4096);
              if (text.includes("WORKSPACE_STILL_LIVE")) output();
            }
          },
          hasSession: () => true,
          onDisconnected() {},
          onStatus() {},
        });
        await attached;
        const encoded = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(48 * 1024 + 60))))
          .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
        // The coordinator handles opaque bytes. This fixture makes the largest wire-valid sealed body.
        const envelope = { revision: 1, parent: null, sealed: encoded };
        const saved = await writer.call("workspace.save", { session_incarnation: writer.sessionIncarnation, envelope });
        const restored = await new Promise<Record<string, unknown>>((resolve) => reader.subscribe({ topic: "workspace.state" }, resolve));
        writer.send(stream, { type: "Input", inSeq: 0n, bytes: new TextEncoder().encode("printf '%s%s\\n' WORKSPACE_ STILL_LIVE\r") });
        await printed;
        return { status: saved.status, matched: JSON.stringify(restored.envelope) === JSON.stringify(envelope), bytes: encoded.length };
      } finally {
        reader.dispose();
        writer.dispose();
      }
    }, { moduleUrl, terminalId });
    expect(result).toEqual({ status: "saved", matched: true, bytes: 65_616 });
    expect(server.bridges.some((bridge) => bridge.attached.size
      && bridge.control.some((frame) => frame.dir === "up" && frame.detail === "workspace.save")
      && [...bridge.output.values()].some((output) => output.includes("WORKSPACE_STILL_LIVE")))).toBe(true);
    await page.screenshot({ path: testInfo.outputPath("workspace-live-terminal.png") });
  } finally {
    await context.close();
    await server.dispose();
  }
});
