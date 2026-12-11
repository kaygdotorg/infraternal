// SPDX-License-Identifier: AGPL-3.0-only
/** Check the exact messages that cross the approved page-to-worker bridge. */
import { expect, test } from "bun:test";
import type { Port } from "./browser";
import { CHOICE_QUERY, EXTENSION_CHANNEL, type Request } from "./channel";
import { announcePresent, askChosenOrigin, BRIDGE_LIMITS, installContentBridge, installOnce } from "./content-bridge";

/** Connect a fake page and worker through the real content bridge. */
function connect(request: Request) {
  const origin = "https://product.example.test";
  const posted: unknown[] = [];
  const received: unknown[] = [];
  const announced: unknown[] = [];
  let incoming: ((event: MessageEvent) => void) | undefined;
  let reply: ((message: unknown) => void) | undefined;
  const pageWindow = {
    location: { origin },
    get top() { return this; },
    addEventListener(type: string, listener: (event: MessageEvent) => void) {
      if (type === "message") incoming = listener;
    },
    removeEventListener() {},
    postMessage(data: unknown) { announced.push(data); },
  };
  const pageDocument = new EventTarget() as Document;
  const page = { onmessage: (_event: { data: unknown }) => {}, postMessage: (data: unknown) => received.push(data), close() {} };
  const port: Port = {
    name: EXTENSION_CHANNEL,
    onMessage: { addListener(listener) { reply = listener; } },
    onDisconnect: { addListener() {} },
    postMessage: (message) => posted.push(message),
    disconnect() {},
  };
  installContentBridge(pageWindow as unknown as Window, pageDocument, { connect: () => port }, origin);
  incoming?.({ source: pageWindow, origin, data: { channel: EXTENSION_CHANNEL, request }, ports: [page] } as unknown as MessageEvent);
  return { posted, received, announced, send: (data: unknown) => page.onmessage({ data }), reply };
}

test("terminal frames cross either side with only type and bytes", () => {
  const request = { type: "open", id: "p".repeat(43), ticket: "t".repeat(43), host: "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c" } as const;
  const bridge = connect(request);
  const bytes = new Uint8Array([1]).buffer;
  const incoming = { type: "bytes", bytes, extra: { ignored: true } };
  bridge.send(incoming);
  bridge.reply?.(incoming);
  expect(bridge.posted).toEqual([request, { type: "bytes", bytes }]);
  // The bridge acknowledges first, so the page knows the extension is there while the worker wakes.
  expect(bridge.received).toEqual([{ type: "bridged" }, { type: "bytes", bytes }]);
});

test("profile ports do not forward binary messages", () => {
  const request = { type: "redeem", ticket: "t".repeat(43) } as const;
  const bridge = connect(request);
  const frame = { type: "bytes", bytes: new Uint8Array([1]).buffer };
  bridge.send(frame);
  bridge.reply?.(frame);
  expect(bridge.posted).toEqual([request]);
  expect(bridge.received).toEqual([{ type: "bridged" }]);
});

test("the bridge tells the page once that it is present, with nothing but the marker", () => {
  const bridge = connect({ type: "status" });
  expect(bridge.announced).toEqual([{ channel: EXTENSION_CHANNEL, present: true }]);
});

test("the bridge says whether it attached: only on the chosen server's top-level page (review #4)", () => {
  const pageWindow = { location: { origin: "https://product.example.test" }, get top() { return this; }, addEventListener() {}, postMessage() {} };
  const runtime = { connect: () => { throw new Error("not reached"); } };
  const doc = new EventTarget() as Document;
  expect(installContentBridge(pageWindow as unknown as Window, doc, runtime, undefined)).toBe(false);
  expect(installContentBridge(pageWindow as unknown as Window, doc, runtime, "https://other.example.test")).toBe(false);
  expect(installContentBridge(pageWindow as unknown as Window, doc, runtime, "https://product.example.test")).toBe(true);
});

test("a run that did not attach leaves no marker, so a later run in the same document can attach (review #4)", async () => {
  const world: Record<symbol, unknown> = {};
  const marker = Symbol("bridge");
  let attempts = 0;
  const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
  // No server chosen yet: nothing attaches, and the marker is given back.
  installOnce(world, marker, async () => { attempts++; return false; });
  await settle();
  expect(world[marker]).toBeUndefined();
  // The server is chosen and access granted: the next run attaches and keeps the marker.
  installOnce(world, marker, async () => { attempts++; return true; });
  await settle();
  expect(world[marker]).toBe(true);
  // A third run in the same document does not attach again; it only runs `again`.
  let again = 0;
  installOnce(world, marker, async () => { attempts++; return true; }, async () => { again++; });
  await settle();
  expect(attempts).toBe(2);
  expect(again).toBe(1);
  // A read that fails counts as "not attached".
  const failing: Record<symbol, unknown> = {};
  installOnce(failing, marker, async () => { throw new Error("storage"); });
  await settle();
  expect(failing[marker]).toBeUndefined();
});

test("an open page hears the extension is back only while it is the chosen server's top page (#784)", () => {
  const origin = "https://product.example.test";
  const announced: unknown[] = [];
  const pageWindow = { location: { origin }, get top() { return this; }, postMessage(data: unknown) { announced.push(data); } };
  expect(announcePresent(pageWindow as never, undefined)).toBe(false);
  expect(announcePresent(pageWindow as never, "https://other.example.test")).toBe(false);
  expect(announcePresent({ ...pageWindow, top: {} } as never, origin)).toBe(false);
  expect(announced).toEqual([]);
  expect(announcePresent(pageWindow as never, origin)).toBe(true);
  expect(announced).toEqual([{ channel: EXTENSION_CHANNEL, present: true }]);
});

/** A terminal request for the bridge, to the device the terminal runs on. */
const openRequest = { type: "open", id: "p".repeat(43), ticket: "t".repeat(43), host: "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c" } as const;

test("a worker refusal reaches the page with its reason, read through the shared list (#893)", () => {
  for (const [sent, seen] of [["session_gone", "session_gone"], ["unverified", "unverified"], ["links_full", "unavailable"], ["anything", "unavailable"]]) {
    const bridge = connect(openRequest);
    bridge.reply?.({ type: "closed", reason: sent });
    expect(bridge.received).toEqual([{ type: "bridged" }, { type: "closed", reason: seen }]);
  }
  // A close with no reason (a drop after the open, or a pause) stays without one.
  const plain = connect(openRequest);
  plain.reply?.({ type: "closed" });
  expect(plain.received).toEqual([{ type: "bridged" }, { type: "closed" }]);
});

test("one page holds up to 32 terminal ports; the next is refused as unavailable (#893)", () => {
  expect(BRIDGE_LIMITS.terminal).toBe(32);
  const origin = "https://product.example.test";
  let incoming: ((event: MessageEvent) => void) | undefined;
  const pageWindow = {
    location: { origin },
    get top() { return this; },
    addEventListener(type: string, listener: (event: MessageEvent) => void) { if (type === "message") incoming = listener; },
    removeEventListener() {},
    postMessage() {},
  };
  let connected = 0;
  const runtime = {
    connect: (): Port => {
      connected++;
      return { name: EXTENSION_CHANNEL, onMessage: { addListener() {} }, onDisconnect: { addListener() {} }, postMessage() {}, disconnect() {} };
    },
  };
  installContentBridge(pageWindow as unknown as Window, new EventTarget() as Document, runtime, origin);
  const pages = Array.from({ length: 33 }, () => {
    const received: unknown[] = [];
    const page = { onmessage: null, postMessage: (data: unknown) => received.push(data), close() {} };
    incoming?.({ source: pageWindow, origin, data: { channel: EXTENSION_CHANNEL, request: openRequest }, ports: [page] } as unknown as MessageEvent);
    return received;
  });
  expect(connected).toBe(32);
  expect(pages[31]).toEqual([{ type: "bridged" }]);
  expect(pages[32]).toEqual([{ type: "closed", reason: "unavailable" }]);
});

/** A worker stand-in for `askChosenOrigin`: records the port name and answers with `answer`, or closes without one. */
function worker(answer?: unknown) {
  const asked: string[] = [];
  let closed = false;
  const runtime = {
    connect({ name }: { name: string }): Port {
      asked.push(name);
      let reply: ((message: unknown) => void) | undefined;
      let gone: (() => void) | undefined;
      queueMicrotask(() => { if (answer === undefined) gone?.(); else reply?.(answer); });
      return {
        name,
        onMessage: { addListener(listener) { reply = listener; } },
        onDisconnect: { addListener(listener) { gone = listener; } },
        postMessage() {},
        disconnect() { closed = true; },
      };
    },
  };
  return { runtime, asked, closed: () => closed };
}

test("a page asks the worker for the chosen origin and gets the value the worker read (#830)", async () => {
  const w = worker({ origin: "https://product.example.test" });
  expect(await askChosenOrigin(w.runtime)).toBe("https://product.example.test");
  expect(w.asked).toEqual([CHOICE_QUERY]);
  expect(w.closed()).toBe(true);
});

test("no answer, an empty answer or a malformed one means no server is chosen (#830)", async () => {
  expect(await askChosenOrigin(worker().runtime)).toBeUndefined();
  expect(await askChosenOrigin(worker({}).runtime)).toBeUndefined();
  expect(await askChosenOrigin(worker({ origin: 7 }).runtime)).toBeUndefined();
});

test("the content script never reads the choice itself: no storage, no database, no deployment module (#830)", async () => {
  // The content script runs in the page's origin: any storage it reads is one the page can write. It must ask the worker.
  for (const file of ["content.ts", "content-bridge.ts"]) {
    const source = await Bun.file(new URL(file, import.meta.url)).text();
    expect(source).not.toMatch(/\bstorage\.(local|sync|session)\b|indexedDB\.|from "\.\/deployment"|readDeployment\(/);
  }
});
