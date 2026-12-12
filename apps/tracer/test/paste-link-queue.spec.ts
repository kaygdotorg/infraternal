/**
 * A 2 MiB paste over the private link keeps the link, arrives intact and in order, and typing stays responsive (#913).
 *
 * The device keeps at most 512 datagrams per browser link and 64 frames per terminal, and drops the link when a burst
 * overflows them. The test double models those queues on its private relay (`POST /__mock/link-queue`, see
 * `LinkQueueModel` in mock-server.ts): it holds each Input for the path's latency, writes at a fixed rate, Acks what it
 * wrote, and closes the relay on an overflow. The page is the product shell with its real terminal, opened through the
 * real roster and pin checks; only the tunnel's cryptography is faked (test/private-path-double.ts).
 *
 * What it measures, and attaches as `paste-latency`: the time from a key press to its echo arriving back over the relay
 * with nothing in flight, the same for a key typed while the paste is being sent, and the longest the page's main
 * thread was busy meanwhile. A key typed behind a paste reaches the host after the paste's bytes (input is one ordered
 * stream), so its echo delay is the paste's remaining transfer time; the main-thread figure says whether the page
 * itself stayed responsive.
 */
import { expect, test, type Page, type WebSocket } from "playwright/test";
import { WebSocketFrameDecoder } from "../../../packages/protocol/src/codec";

/** The device's real bounds (`LINK_QUEUE`, `TERMINAL_QUEUE` in `crates/infraternal-agent/src/browser_peers.rs`). */
const DEVICE = { datagrams: 512, frames: 64 };
/** How fast the modelled device writes input to the PTY, in bytes per millisecond (4 MB/s). */
const WRITE_BYTES_PER_MS = 4096;
/** How long the modelled device holds each Input before writing it: the latency inside the device, on top of the test link's. */
const DELAY_MS = 20;
/** The acceptance size from #913. */
const PASTE_BYTES = 2 * 1024 * 1024;
/** Keys timed with nothing in flight: capitals, which the pasted text never contains, so each echo is found by its key. */
const IDLE_KEYS = "ABCDEFGHI";
/** Keys timed after the paste has been sent, to show typing is back to its idle delay. */
const AFTER_KEYS = "JKLMNOPQR";
/** The key typed while the paste is in flight. */
const TYPED_DURING = "T";

/** What `/__mock/state` reports about the link and the input the host received. */
interface LinkState {
  echoed_text: string;
  link_drops: number;
  link_queue_peak: number;
}

/** The double's state for this spec. */
async function linkState(page: Page): Promise<LinkState> {
  return await (await page.context().request.get("/__mock/state")).json() as LinkState;
}

/** Output the page received over a relay, decoded, with the time (ms, this process's clock) each frame arrived. */
interface Received {
  at: number;
  text: string;
}

/** Decodes every Output frame the page receives on `relay` into `into`. The relay's first message is the device's statement. */
function recordOutput(relay: WebSocket, into: Received[]): void {
  let decoder = new WebSocketFrameDecoder();
  relay.on("framereceived", ({ payload }) => {
    const at = performance.now();
    if (typeof payload === "string") return;
    try {
      decoder.feed(new Uint8Array(payload), (_stream, frame) => {
        if (frame.type === "Output") into.push({ at, text: new TextDecoder().decode(frame.bytes) });
      });
    } catch {
      decoder = new WebSocketFrameDecoder();
    }
  });
}

/** Presses `key` and resolves with the milliseconds until its echo arrives back over the relay. */
async function echoDelay(page: Page, output: Received[], key: string): Promise<number> {
  const from = output.length;
  const pressed = performance.now();
  await page.keyboard.press(key === key.toUpperCase() ? `Shift+${key}` : key);
  let echoed: Received | undefined;
  await expect.poll(() => (echoed = output.slice(from).find((entry) => entry.text.includes(key))) !== undefined, {
    timeout: 120_000, intervals: [1],
  }).toBe(true);
  return echoed!.at - pressed;
}

/** The median of `values`. */
function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)]!;
}

test("a 2 MiB paste keeps the private link, arrives in order, and typing stays responsive", async ({ page }, testInfo) => {
  test.setTimeout(240_000);
  const request = page.context().request;
  await request.post("/__mock/reset");
  expect((await request.post("/__mock/private-path", { data: {} })).ok()).toBe(true);
  expect((await request.post("/__mock/link-queue", {
    data: { ...DEVICE, write_bytes_per_ms: WRITE_BYTES_PER_MS, delay_ms: DELAY_MS },
  })).ok()).toBe(true);
  const relays: WebSocket[] = [];
  const output: Received[] = [];
  page.on("websocket", (socket) => {
    if (!socket.url().includes("/__mock/private-relay")) return;
    relays.push(socket);
    recordOutput(socket, output);
  });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  const option = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
  await option.waitFor({ state: "visible", timeout: 30_000 });
  await option.click();
  const host = page.locator(".sh-root .terminal-host").first();
  await expect(host).toBeVisible({ timeout: 30_000 });
  await expect.poll(() => relays.length, { timeout: 30_000 }).toBe(1);
  await expect.poll(() => page.evaluate(() => Object.values(window.__infraternalBrowserMeshRoutes ?? {})), { timeout: 30_000 }).toEqual(["mesh"]);
  await host.click();

  const idle: number[] = [];
  for (const key of IDLE_KEYS) idle.push(await echoDelay(page, output, key));

  // Watch the main thread from inside the page: the longest stretch a zero-delay timer waited.
  await page.evaluate(() => {
    const watch = { longest: 0, last: performance.now(), on: true };
    (window as unknown as { __pasteWatch: typeof watch }).__pasteWatch = watch;
    const tick = () => {
      const now = performance.now();
      watch.longest = Math.max(watch.longest, now - watch.last);
      watch.last = now;
      if (watch.on) setTimeout(tick, 0);
    };
    setTimeout(tick, 0);
  });
  // Paste as the browser does: a paste event with the text on the focused terminal.
  let pasted = "";
  for (let line = 0; pasted.length < PASTE_BYTES; line += 1) pasted += `${line.toString(36)}\r\n`;
  pasted = pasted.slice(0, PASTE_BYTES);
  const pasteStarted = performance.now();
  await page.evaluate((text) => {
    const data = new DataTransfer();
    data.setData("text/plain", text);
    document.activeElement!.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  }, pasted);
  const typedDuring = await echoDelay(page, output, TYPED_DURING);
  const pasteToTypedEcho = performance.now() - pasteStarted;
  const longestGap = await page.evaluate(() => {
    const watch = (window as unknown as { __pasteWatch: { longest: number; on: boolean } }).__pasteWatch;
    watch.on = false;
    return watch.longest;
  });

  const after: number[] = [];
  for (const key of AFTER_KEYS) after.push(await echoDelay(page, output, key));

  // Everything arrived, once and in order, and the device never had to drop the link.
  const expected = IDLE_KEYS + pasted + TYPED_DURING + AFTER_KEYS;
  await expect.poll(async () => (await linkState(page)).echoed_text.length, { timeout: 60_000 }).toBe(expected.length);
  const state = await linkState(page);
  expect(state.echoed_text === expected, "the host received every byte once, in order").toBe(true);
  expect(state.link_drops).toBe(0);
  expect(relays.length, "the link was never dropped and reopened").toBe(1);
  expect(state.link_queue_peak).toBeLessThan(DEVICE.datagrams / 2);

  const numbers = {
    model: { ...DEVICE, write_bytes_per_ms: WRITE_BYTES_PER_MS, delay_ms: DELAY_MS },
    idle_echo_ms: { median: median(idle), max: Math.max(...idle), samples: idle },
    during_paste: { typed_key_echo_ms: typedDuring, paste_to_typed_echo_ms: pasteToTypedEcho, longest_main_thread_gap_ms: longestGap },
    after_paste_echo_ms: { median: median(after), max: Math.max(...after), samples: after },
    link_queue_peak_datagrams: state.link_queue_peak,
  };
  console.log(`paste-latency ${JSON.stringify(numbers)}`);
  await testInfo.attach("paste-latency", { body: JSON.stringify(numbers, null, 2), contentType: "application/json" });
});
