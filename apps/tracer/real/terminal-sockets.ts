/**
 * What a test learns from the browser's own terminal WebSockets: the frames each socket sent and received (never
 * terminal text), and the program's own answer to `stty size`. Shared by the resize, reflow and engine specs, so each
 * counts Resize frames and asks the shell the same way in every browser engine.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Locator, type Page } from "playwright/test";
import { WebSocketFrameDecoder } from "../../../packages/protocol/src/codec";

/** What one terminal WebSocket carried, in order, with the browser-side arrival time of each event. */
export interface Connection {
  order: string[];
  /** The pixel size each Resize carried, as `WxH`, in the same order as the `resize:` steps. */
  pixels: string[];
  attachAt?: number;
  fenceAt?: number;
  lastRepaintAt?: number;
  snapshots: number;
  approximate: number;
}

/** Records attach, resize, replay-fence and repaint frames on every terminal socket of `page`; never terminal text. */
export function observe(page: Page): Connection[] {
  const connections: Connection[] = [];
  page.on("websocket", (socket) => {
    if (!socket.url().endsWith("/v1/ws")) return;
    const connection: Connection = { order: [], pixels: [], snapshots: 0, approximate: 0 };
    connections.push(connection);
    const up = new WebSocketFrameDecoder(), down = new WebSocketFrameDecoder();
    socket.on("framesent", ({ payload }) => {
      if (typeof payload === "string") return;
      up.feed(new Uint8Array(payload), (_stream, frame) => {
        if (frame.type === "AttachTerm") { connection.attachAt ??= performance.now(); connection.order.push("attach"); }
        if (frame.type === "Resize") { connection.order.push(`resize:${frame.cols}x${frame.rows}`); connection.pixels.push(`${frame.pxW}x${frame.pxH}`); }
      });
    });
    socket.on("framereceived", ({ payload }) => {
      if (typeof payload === "string") return;
      down.feed(new Uint8Array(payload), (_stream, frame) => {
        if (frame.type === "Snapshot") {
          connection.snapshots++;
          connection.lastRepaintAt = performance.now();
          connection.order.push("snapshot");
        }
        if (frame.type !== "Event") return;
        const notice = JSON.parse(new TextDecoder().decode(frame.eventJson));
        if (notice.type === "terminal.replay_complete") {
          connection.fenceAt ??= performance.now();
          connection.order.push(`fence:${notice.cols}x${notice.rows}`);
        }
        if (notice.type === "terminal.snapshot" && notice.approximate === true) connection.approximate++;
      });
    });
  });
  return connections;
}

/** The Resize sizes a connection sent, in order. */
export function sizes(connection: Connection): string[] {
  return connection.order.filter((step) => step.startsWith("resize:"));
}

/** Asks the shell for its size by writing it to a file this test reads: the program's own answer, as `colsxrows`. */
export async function programSize(page: Page, host: Locator, dir: string, name: string): Promise<string> {
  const file = join(dir, name);
  await host.click();
  await page.keyboard.type(`stty size > ${file}\n`);
  let seen = "";
  await expect.poll(async () => {
    const match = /^(\d+) (\d+)\s*$/.exec(await readFile(file, "utf8").catch(() => ""));
    seen = match ? `${match[2]}x${match[1]}` : "";
    return seen;
  }, { message: "the shell answers stty size", timeout: 15_000 }).not.toBe("");
  return seen;
}

/** A private scratch directory for the shell's answers, and its removal. */
export async function answerDir(): Promise<{ dir: string; remove: () => Promise<void> }> {
  const dir = await mkdtemp(join(tmpdir(), "rf"));
  return { dir, remove: () => rm(dir, { recursive: true, force: true }) };
}
