// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The asynchronous socket source of `MuxConnection` (D422, D491, #893 S6): one ask at a time, superseded asks closed on
 * arrival, a hidden page that never asks, and the failure schedule a caller chooses. Plain stand-ins for `window`,
 * `document` and sockets; nothing here touches the network.
 */
import { afterEach, beforeEach, expect, test } from "bun:test";
import { MuxConnection, type StreamHandler } from "./connection";

/** A socket the source hands over; it records closes and is already open, like a mesh tunnel on resolve. */
class SourceSocket {
  static OPEN = 1;
  readyState = 1;
  binaryType = "";
  onopen: (() => void) | null = null;
  onclose: ((event?: { code?: number | undefined; reason?: string | undefined }) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: ArrayBuffer }) => void) | null = null;
  readonly closes: Array<{ code?: number | undefined; reason?: string | undefined }> = [];
  readonly sent: unknown[] = [];
  /** Bytes the connection sends; recorded only. */
  send(data: unknown): void { this.sent.push(data); }
  /** Close once and report it. */
  close(code?: number, reason?: string): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closes.push({ code, reason });
    this.onclose?.({ code, reason });
  }
}

/** A stream handler that records nothing; these tests look at the connection, not the terminal. */
const handler = (): StreamHandler => ({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => false, onStatus() {} });

/** One source ask the test answers by hand. */
interface Ask { signal: AbortSignal; resolve(socket: SourceSocket): void; reject(error: unknown): void }

/** The globals the tests replace with stand-ins. */
const globals = globalThis as unknown as Record<string, unknown>;
/** The real globals, put back after each test. */
let original: Record<string, unknown>;
/** Whether the stand-in page is hidden. */
let hidden = false;
/** Listeners on the stand-in `document`, by event type. */
const docListeners = new Map<string, Set<() => void>>();
/** Listeners on the stand-in `window`, by event type. */
const winListeners = new Map<string, Set<() => void>>();
/** Timers the connection set, run by hand. */
let timers: Array<{ id: number; delay: number; run: () => void }> = [];
/** The next stand-in timer id. */
let nextTimer = 1;
/** URLs any `new WebSocket` saw: the source path must open none. */
let constructed: string[] = [];

beforeEach(() => {
  original = { window: globals.window, document: globals.document, location: globals.location, WebSocket: globals.WebSocket };
  hidden = false;
  docListeners.clear();
  winListeners.clear();
  timers = [];
  constructed = [];
  const add = (map: Map<string, Set<() => void>>) => (type: string, listener: () => void) => { if (!map.has(type)) map.set(type, new Set()); map.get(type)!.add(listener); };
  const remove = (map: Map<string, Set<() => void>>) => (type: string, listener: () => void) => { map.get(type)?.delete(listener); };
  globals.window = {
    setTimeout: (run: () => void, delay: number) => { const id = nextTimer++; timers.push({ id, delay, run }); return id; },
    clearTimeout: (id: number) => { timers = timers.filter((t) => t.id !== id); },
    addEventListener: add(winListeners),
    removeEventListener: remove(winListeners),
  };
  globals.document = { get hidden() { return hidden; }, addEventListener: add(docListeners), removeEventListener: remove(docListeners) };
  globals.location = { protocol: "https:", host: "source.example.test" };
  globals.WebSocket = class { static OPEN = 1; static CLOSED = 3; constructor(url: string) { constructed.push(url); } };
});

afterEach(() => {
  for (const key of Object.keys(original)) {
    if (original[key] === undefined) delete globals[key]; else globals[key] = original[key];
  }
});

/** A connection whose source records every ask for the test to answer. */
function sourced(onSourceFailure?: (error: unknown, failures: number) => number | undefined): { connection: MuxConnection; asks: Ask[] } {
  const asks: Ask[] = [];
  const connection = new MuxConnection({
    socketSource: (signal) => new Promise<WebSocket>((resolve, reject) => {
      asks.push({ signal, resolve: (socket) => resolve(socket as unknown as WebSocket), reject });
    }),
    ...(onSourceFailure ? { onSourceFailure } : {}),
  });
  return { connection, asks };
}

/** Let queued promise callbacks run. */
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

/** Fire the page's visibility change. */
function setHidden(next: boolean): void {
  hidden = next;
  for (const listener of [...(docListeners.get("visibilitychange") ?? [])]) listener();
}

test("concurrent triggers while an ask is pending make exactly one source call", async () => {
  const { connection, asks } = sourced();
  connection.openStream(handler());
  connection.openStream(handler());
  connection.connectNow();
  connection.retryForInput();
  for (const listener of [...(winListeners.get("focus") ?? [])]) listener();
  for (const listener of [...(winListeners.get("pageshow") ?? [])]) listener();
  connection.subscribe({ topic: "x" }, () => {});
  expect(asks).toHaveLength(1);
  const socket = new SourceSocket();
  asks[0]!.resolve(socket);
  await flush();
  expect(asks).toHaveLength(1);
  expect(constructed).toEqual([]);
  connection.dispose();
});

test("dispose during a pending ask aborts it, closes the late socket and opens no stream on it", async () => {
  const { connection, asks } = sourced();
  connection.openStream(handler());
  expect(asks).toHaveLength(1);
  connection.dispose();
  expect(asks[0]!.signal.aborted).toBe(true);
  const late = new SourceSocket();
  asks[0]!.resolve(late);
  await flush();
  expect(late.readyState).toBe(3);
  expect(late.sent).toHaveLength(0);
  expect(late.onopen).toBeNull();
});

test("reconnectNow restarts a pending ask: the old one aborts, its late socket closes, one new ask starts", async () => {
  const { connection, asks } = sourced();
  connection.openStream(handler());
  connection.reconnectNow();
  expect(asks).toHaveLength(2);
  expect(asks[0]!.signal.aborted).toBe(true);
  const late = new SourceSocket();
  asks[0]!.resolve(late);
  const fresh = new SourceSocket();
  asks[1]!.resolve(fresh);
  await flush();
  expect(late.readyState).toBe(3);
  expect(fresh.readyState).toBe(1);
  // A second reconnectNow on a live socket retires it and asks once more.
  connection.reconnectNow();
  expect(fresh.readyState).toBe(3);
  expect(asks).toHaveLength(3);
  connection.dispose();
});

test("a hidden page never asks; showing it asks once", async () => {
  hidden = true;
  const { connection, asks } = sourced();
  connection.openStream(handler());
  expect(asks).toHaveLength(0);
  setHidden(false);
  expect(asks).toHaveLength(1);
  connection.dispose();
});

test("hiding during a pending ask drops it; the late socket closes and showing again asks afresh", async () => {
  const { connection, asks } = sourced();
  connection.openStream(handler());
  setHidden(true);
  expect(asks[0]!.signal.aborted).toBe(true);
  const late = new SourceSocket();
  asks[0]!.resolve(late);
  await flush();
  expect(late.readyState).toBe(3);
  setHidden(false);
  expect(asks).toHaveLength(2);
  connection.dispose();
});

test("a failed ask waits the delay the caller names, and a refusal (undefined) stops until the person acts", async () => {
  const seen: number[] = [];
  const { connection, asks } = sourced((error, failures) => { seen.push(failures); return error === "refused" ? undefined : 2000; });
  connection.openStream(handler());
  asks[0]!.reject(new Error("503"));
  await flush();
  expect(seen).toEqual([1]);
  expect(timers.map((t) => t.delay)).toEqual([2000]);
  timers.shift()!.run();
  expect(asks).toHaveLength(2);
  asks[1]!.reject("refused");
  await flush();
  expect(timers).toHaveLength(0);
  // Nothing asks by itself: input, focus and a page show are not the person's act of retrying.
  connection.retryForInput();
  for (const listener of [...(winListeners.get("focus") ?? [])]) listener();
  expect(asks).toHaveLength(2);
  connection.connectNow();
  expect(asks).toHaveLength(3);
  connection.dispose();
});

test("back online during a wait asks at once", async () => {
  const { connection, asks } = sourced(() => 30_000);
  connection.openStream(handler());
  asks[0]!.reject(new Error("offline"));
  await flush();
  for (const listener of [...(winListeners.get("online") ?? [])]) listener();
  expect(asks).toHaveLength(2);
  connection.dispose();
});

test("a source stopped by a refusal asks again on connectNow, once, and input alone does not", async () => {
  const { connection, asks } = sourced(() => undefined);
  connection.openStream(handler());
  asks[0]!.reject(new Error("refused"));
  await flush();
  expect(timers).toHaveLength(0);
  connection.retryForInput();
  expect(asks).toHaveLength(1);
  connection.connectNow();
  connection.connectNow();
  expect(asks).toHaveLength(2);
  expect(constructed).toEqual([]);
  connection.dispose();
});

test("connectNow on a stopped source while hidden asks once the page is shown (#893 Neon r1 P1)", async () => {
  const { connection, asks } = sourced(() => undefined);
  connection.openStream(handler());
  asks[0]!.reject(new Error("unverified"));
  await flush();
  // Hidden: the anchor arrives and the window asks again, but a hidden page leases nothing (D422).
  hidden = true;
  connection.connectNow();
  expect(asks).toHaveLength(1);
  setHidden(false);
  expect(asks).toHaveLength(2);
  expect(constructed).toEqual([]);
  connection.dispose();
});

test("Try again after five failures waits from the first step again (#893 Neon r1 P3)", async () => {
  const seen: number[] = [];
  const { connection, asks } = sourced((_error, failures) => { seen.push(failures); return 2000; });
  connection.openStream(handler());
  for (let i = 0; i < 5; i += 1) {
    asks.at(-1)!.reject(new Error("503"));
    await flush();
    timers.shift()!.run();
  }
  expect(seen).toEqual([1, 2, 3, 4, 5]);
  // reconnectNow (the strip's Try again) starts the count over. A hint (connectNow: a device back online, the timer cut
  // short) keeps it, so a device that flaps online never resets the backoff.
  connection.reconnectNow();
  asks.at(-1)!.reject(new Error("503"));
  await flush();
  connection.connectNow();
  asks.at(-1)!.reject(new Error("503"));
  await flush();
  expect(seen).toEqual([1, 2, 3, 4, 5, 1, 2]);
  connection.dispose();
});

test("restarting a stream for a new request asks the source once (#893 Neon r1 P3)", async () => {
  const { connection, asks } = sourced(() => undefined);
  let stream = connection.openStream(handler());
  asks[0]!.reject(new Error("refused"));
  await flush();
  // A terminal's retarget closes its stream and opens another; reconnectFor runs it after the one fresh ask.
  connection.reconnectFor(() => { connection.closeStream(stream); stream = connection.openStream(handler()); });
  expect(asks).toHaveLength(2);
  expect(asks[1]!.signal.aborted).toBe(false);
  connection.dispose();
  // The old order (restart, then reconnectNow) asked twice, the first ask aborted at once.
  const old = sourced(() => undefined);
  let oldStream = old.connection.openStream(handler());
  old.asks[0]!.reject(new Error("refused"));
  await flush();
  old.connection.closeStream(oldStream);
  oldStream = old.connection.openStream(handler());
  old.connection.reconnectNow();
  expect(old.asks).toHaveLength(3);
  expect(old.asks[1]!.signal.aborted).toBe(true);
  old.connection.dispose();
});
