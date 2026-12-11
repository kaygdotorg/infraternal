// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for terminals that ride this browser's extension (#580, #784 U7a): which route a terminal takes, the
 * ticket request, the fallback to the server path on each failure, the Connection Details route, and the close and
 * reopen around a hidden tab. The extension, the server and the page are stand-ins; nothing here loads WebAssembly.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  ExtensionRouteError,
  openExtensionRoute,
  requestTerminalTicket,
  terminalRoute,
  type ExtensionFallbackReason,
  type ExtensionRouteDeps,
  type TerminalPort,
} from "./browser-extension-terminal";
import { connectBrowserMeshMux, type MeshOpenDeps } from "./browser-peer.on-demand";
import { RECORD_KEY } from "./browser-extension-link";
import type { MeshPeerSocket } from "../../../packages/browser-peer/src/index";

/** A profile id as the extension reports it. */
const PROFILE = "c0ffee00-0000-4000-8000-000000000001";
/** The enrolled host the terminal runs on. */
const HOST = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** A well-formed one-use ticket: 43 URL-safe base64 characters. */
const TICKET = "A".repeat(42) + "1";
/** The record "Connect this browser" leaves behind. */
const LINK = { id: PROFILE, at: 0, browser: "Chrome" };

/** A stand-in for the extension's page-side socket; `admit` and `refuse` play the worker's answer. */
class FakePort implements TerminalPort {
  binaryType: BinaryType = "arraybuffer";
  readyState = 0;
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  readonly sent: ArrayBuffer[] = [];
  closes: Array<{ code: number; reason: string }> = [];
  /** Remember what the page asked the extension for. */
  constructor(readonly id: string, readonly ticket: string, readonly host: string, readonly session?: string) {}
  /** The worker admits the port: it opens. */
  admit(): void { this.readyState = 1; this.onopen?.(new Event("open")); }
  /** The worker refuses the port: it closes before it opens. */
  refuse(): void { this.close(1000, ""); }
  /** Record outgoing mux bytes, refusing them on a port that is not open, as the real one does. */
  send(data: ArrayBuffer | ArrayBufferView<ArrayBuffer>): void {
    if (this.readyState !== 1) throw new DOMException("Socket is closed", "InvalidStateError");
    this.sent.push(ArrayBuffer.isView(data) ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) : data);
  }
  /** Close once and report it, as the real port does. */
  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closes.push({ code, reason });
    this.onclose?.(new CloseEvent("close", { code, reason }));
  }
}

/** Stand-in extension and server. `answer` decides each ticket reply; `admit` decides whether each socket opens. */
function extension(over: {
  answer?: () => Response | Promise<Response>;
  status?: () => Promise<unknown>;
  admit?: (port: FakePort) => void;
} = {}): ExtensionRouteDeps & { requests: Array<{ url: string; init: RequestInit }>; ports: FakePort[] } {
  const requests: Array<{ url: string; init: RequestInit }> = [];
  const ports: FakePort[] = [];
  return {
    requests,
    ports,
    fetch: async (url, init) => {
      requests.push({ url, init });
      return over.answer ? over.answer() : Response.json({ ticket: TICKET });
    },
    status: over.status ?? (async () => ({ id: PROFILE, paused: false })),
    socket: (id, ticket, host, session) => {
      const port = new FakePort(id, ticket, host, session);
      ports.push(port);
      queueMicrotask(() => (over.admit ?? ((p) => p.admit()))(port));
      return port;
    },
  };
}

/** The non-secret counters a headed proof reads from the page. */
const counters = () => window.__infraternalExtensionTerminal;

/** A minimal page: `window`, `document` (with a visibility switch), `location` and a `/v1/ws` WebSocket double. */
function page(): { setHidden(hidden: boolean): void; serverSockets: string[]; restore(): void } {
  const globals = globalThis as unknown as Record<string, unknown>;
  const original = { window: globals.window, document: globals.document, location: globals.location, WebSocket: globals.WebSocket };
  const listeners = new Set<() => void>();
  let hidden = false;
  const serverSockets: string[] = [];
  class ServerSocket {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    readyState = 0; binaryType = ""; onopen = null; onclose = null; onerror = null; onmessage = null;
    /** Record that the terminal fell back to the server path, and where. */
    constructor(url: string) { serverSockets.push(url); }
    /** Bytes to the server are not under test here. */
    send(): void {}
    /** Mark closed; the server path is not under test here. */
    close(): void { this.readyState = 3; }
  }
  globals.window = {
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener() {},
    removeEventListener() {},
  };
  globals.document = {
    get hidden() { return hidden; },
    get visibilityState() { return hidden ? "hidden" : "visible"; },
    addEventListener: (type: string, listener: () => void) => { if (type === "visibilitychange") listeners.add(listener); },
    removeEventListener: (type: string, listener: () => void) => { if (type === "visibilitychange") listeners.delete(listener); },
  };
  globals.location = { protocol: "https:", host: "tracer.example.test" };
  globals.WebSocket = ServerSocket;
  return {
    serverSockets,
    setHidden(next) { hidden = next; for (const listener of [...listeners]) listener(); },
    restore() { Object.assign(globals, original); },
  };
}

/** A storage holding `link` as the extension record, or nothing. */
const storage = (link?: object): Pick<Storage, "getItem"> => ({ getItem: (key) => (key === RECORD_KEY && link ? JSON.stringify(link) : null) });

/** Mesh dependencies that only record that the in-page peer was asked for. */
function inPage(calls: string[]): MeshOpenDeps {
  return {
    trustedAnchor: async () => undefined,
    rosterKey: async () => { throw new Error("unused"); },
    firstPin: async () => { calls.push("in-page pin"); return { nodeHostId: new Uint8Array(16), nodeIdentity: new Uint8Array([1]) }; },
    open: async () => { calls.push("in-page open"); return { close() {}, sleep() {}, notifyWakeClose() {}, metrics: () => ({}) } as unknown as MeshPeerSocket; },
  };
}

/** Wait until the event loop settles: queued microtasks and the timers they started. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("which route a terminal takes (#784 U7a)", () => {
  test("switch off: the server path, whatever the record says", () => {
    expect(terminalRoute(false, undefined)).toBe("server");
    expect(terminalRoute(false, LINK)).toBe("server");
  });

  test("switch on with no linked extension: the in-page mesh peer", () => {
    expect(terminalRoute(true, undefined)).toBe("mesh");
  });

  test("switch on with a linked extension: the extension", () => {
    expect(terminalRoute(true, LINK, false)).toBe("extension");
  });

  test("a browser holding a roster anchor keeps the in-page peer even with a linked extension (D491)", () => {
    expect(terminalRoute(true, LINK, true)).toBe("mesh");
    expect(terminalRoute(false, LINK, true)).toBe("server");
  });
});

describe("a terminal through the extension (#784 U7a)", () => {
  let env: ReturnType<typeof page>;
  beforeEach(() => { env = page(); });
  afterEach(() => { env.restore(); });

  test("the ticket request is a same-origin POST naming the profile, host and session, and never follows a redirect", async () => {
    const ext = extension();
    const ticket = await requestTerminalTicket(ext.fetch, PROFILE, HOST, "sess-1", new AbortController().signal);
    expect(ticket).toBe(TICKET);
    expect(ext.requests).toHaveLength(1);
    const { url, init } = ext.requests[0]!;
    expect(url).toBe("/v1/mesh/browser-extension/terminal");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(init.redirect).toBe("error");
    expect(new Headers(init.headers).get("content-type")).toBe("application/json");
    expect(JSON.parse(String(init.body))).toEqual({ profile_id: PROFILE, target_host_id: HOST, session_id: "sess-1" });
    await requestTerminalTicket(ext.fetch, PROFILE, HOST, undefined, new AbortController().signal);
    // A new terminal names no session at all, not an empty one.
    expect(JSON.parse(String(ext.requests[1]!.init.body))).toEqual({ profile_id: PROFILE, target_host_id: HOST });
  });

  test("the socket carries the profile, the ticket, the host and the session, and opens only once the worker admits it", async () => {
    let admit: (() => void) | undefined;
    const ext = extension({ admit: (port) => { admit = () => port.admit(); } });
    let opened = false;
    const route = openExtensionRoute(PROFILE, HOST, "sess-2", new AbortController().signal, ext).then((r) => { opened = true; return r; });
    await settle();
    expect(opened).toBe(false);
    const port = ext.ports[0]!;
    expect([port.id, port.ticket, port.host, port.session]).toEqual([PROFILE, TICKET, HOST, "sess-2"]);
    admit!();
    await route;
    expect(opened).toBe(true);
    expect(counters()?.opens).toBeGreaterThanOrEqual(1);
  });

  const failures: Array<[string, Parameters<typeof extension>[0], ExtensionFallbackReason]> = [
    // A refusal is a refusal even when its body happens to look like a ticket.
    ["the server refuses the ticket", { answer: () => Response.json({ ticket: TICKET }, { status: 403 }) }, "ticket"],
    ["the ticket request fails on the network", { answer: () => { throw new TypeError("offline"); } }, "ticket"],
    ["the reply is not a ticket", { answer: () => Response.json({ ticket: "short" }) }, "ticket"],
    ["the extension does not answer", { status: async () => { throw new Error("Browser extension unavailable"); } }, "missing"],
    ["the extension is paused", { status: async () => ({ id: PROFILE, paused: true }) }, "paused"],
    ["the extension holds another profile", { status: async () => ({ id: "other", paused: false }) }, "unlinked"],
    ["the worker closes the socket before it opens", { admit: (port) => port.refuse() }, "closed"],
  ];
  for (const [what, over, reason] of failures) {
    test(`${what}: the open fails with "${reason}", counted, and no socket is left open`, async () => {
      const before = counters()?.fallbacks[reason] ?? 0;
      const ext = extension(over);
      const error = await openExtensionRoute(PROFILE, HOST, undefined, new AbortController().signal, ext).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(ExtensionRouteError);
      expect((error as ExtensionRouteError).reason).toBe(reason);
      expect(counters()?.fallbacks[reason]).toBe(before + 1);
      expect(counters()?.last).toBe(reason);
      // A ticket goes to the extension only after its check passed, so only a worker refusal ever made a port.
      expect(ext.ports).toHaveLength(reason === "closed" ? 1 : 0);
      if (reason === "closed") expect(ext.ports[0]!.readyState).toBe(3);
    });
  }

  test("a cancel while the extension's status answer is pending ends the open at once, uncounted", async () => {
    const ext = extension({ status: () => new Promise(() => undefined) });
    const abort = new AbortController();
    const before = JSON.stringify(counters()?.fallbacks ?? {});
    const route = openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
    await settle();
    abort.abort();
    const error = await route;
    expect((error as DOMException).name).toBe("AbortError");
    expect(ext.ports).toHaveLength(0);
    expect(JSON.stringify(counters()?.fallbacks ?? {})).toBe(before);
  });

  test("an open that starts already cancelled asks neither the server nor the extension, and leaves nothing unhandled", async () => {
    const abort = new AbortController();
    abort.abort();
    let asked = 0;
    const ext = extension({ status: () => { asked += 1; return Promise.reject(new Error("late bridge timeout")); } });
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => { unhandled.push(reason); };
    process.on("unhandledRejection", onUnhandled);
    try {
      const error = await openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
      await settle();
      expect((error as DOMException).name).toBe("AbortError");
      expect(ext.requests).toHaveLength(0);
      expect(asked).toBe(0);
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  test("a cancel in the same task as the worker's admission closes the port instead of handing it on", async () => {
    const abort = new AbortController();
    const ext = extension({ admit: (port) => { port.admit(); abort.abort(); } });
    const error = await openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
    expect((error as DOMException).name).toBe("AbortError");
    expect(ext.ports[0]!.readyState).toBe(3);
  });

  test("a port the worker closes in the same task as its admission is a closed open, not a dead terminal", async () => {
    const ext = extension({ admit: (port) => { port.admit(); port.close(1006, ""); } });
    const error = await openExtensionRoute(PROFILE, HOST, undefined, new AbortController().signal, ext).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ExtensionRouteError);
    expect((error as ExtensionRouteError).reason).toBe("closed");
  });

  test("a cancelled open is a cancellation: nothing is counted and the half-open socket closes", async () => {
    const ext = extension({ admit: () => undefined });
    const abort = new AbortController();
    const before = JSON.stringify(counters()?.fallbacks ?? {});
    const route = openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
    await settle();
    abort.abort();
    const error = await route;
    expect((error as DOMException).name).toBe("AbortError");
    expect(ext.ports[0]!.readyState).toBe(3);
    expect(JSON.stringify(counters()?.fallbacks ?? {})).toBe(before);
  });

  test("with the switch on and no record, the terminal opens on the in-page peer and never asks the extension", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await connectBrowserMeshMux({ windowId: "w-page", hostId: HOST, deps: { enabled: () => true, storage: storage(), mesh: inPage(calls), extension: ext } });
    expect(calls).toEqual(["in-page pin", "in-page open"]);
    expect(ext.requests).toHaveLength(0);
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("page");
    mux.dispose();
  });

  test("with a linked extension, the terminal rides the extension and Connection Details says mesh", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await connectBrowserMeshMux({ windowId: "w-ext", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh: inPage(calls), extension: ext } });
    expect(calls).toEqual([]);
    expect(ext.requests).toHaveLength(1);
    expect(window.__infraternalBrowserMeshRoutes?.["w-ext"]).toBe("mesh");
    expect(window.__infraternalBrowserMeshPeer?.path).toBe("mesh");
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("extension");
    // The terminal's mux frames go out through the extension port.
    mux.connection.openStream({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => false, onStatus() {} });
    await settle();
    expect(ext.ports[0]!.sent.length).toBeGreaterThan(0);
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
    expect(window.__infraternalBrowserMeshRoutes?.["w-ext"]).toBeUndefined();
    expect(ext.ports[0]!.readyState).toBe(3);
  });

  test("with a roster anchor and a linked extension, the terminal stays on the in-page roster peer (D491)", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mesh: MeshOpenDeps = {
      ...inPage(calls),
      trustedAnchor: async () => new Uint8Array(32),
      rosterKey: async () => { calls.push("roster check"); return { generation: 1, nodeIdentity: new Uint8Array([1]) }; },
    };
    const mux = await connectBrowserMeshMux({ windowId: "w-anchor", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh, extension: ext } });
    expect(calls).toContain("in-page open");
    expect(calls).not.toContain("in-page pin");
    expect(ext.requests).toHaveLength(0);
    expect(ext.ports).toHaveLength(0);
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("page");
    mux.dispose();
  });

  test("a failed first open throws, so the window keeps its server-path terminal", async () => {
    const ext = extension({ answer: () => new Response("", { status: 500 }) });
    const error = await connectBrowserMeshMux({ windowId: "w-fail", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh: inPage([]), extension: ext } }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ExtensionRouteError);
    expect(window.__infraternalBrowserMeshRoutes?.["w-fail"]).toBeUndefined();
  });

  test("a drop while visible falls back to /v1/ws, counted, and Connection Details says so", async () => {
    const ext = extension();
    const before = counters()?.fallbacks.dropped ?? 0;
    const mux = await connectBrowserMeshMux({ windowId: "w-drop", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh: inPage([]), extension: ext } });
    mux.connection.openStream({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => true, onStatus() {} });
    await settle();
    ext.ports[0]!.close(1006, "");
    mux.connection.connectNow();
    await settle();
    expect(env.serverSockets).toEqual(["wss://tracer.example.test/v1/ws"]);
    expect(window.__infraternalBrowserMeshRoutes?.["w-drop"]).toBe("server");
    expect(counters()?.fallbacks.dropped).toBe(before + 1);
    mux.dispose();
  });

  test("hidden: the extension socket closes; visible again: a fresh ticket and a fresh socket carry the terminal", async () => {
    const ext = extension();
    const mux = await connectBrowserMeshMux({ windowId: "w-hide", hostId: HOST, sessionId: () => "sess-3", deps: { enabled: () => true, storage: storage(LINK), mesh: inPage([]), extension: ext } });
    mux.connection.openStream({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => true, onStatus() {} });
    await settle();
    const first = ext.ports[0]!;

    env.setHidden(true);
    expect(first.readyState).toBe(3);
    expect(window.__infraternalBrowserMeshRoutes?.["w-hide"]).toBe("sleeping");
    // A hidden tab does not fall back to the server either.
    await settle();
    expect(env.serverSockets).toHaveLength(0);

    env.setHidden(false);
    await settle();
    await settle();
    expect(ext.requests).toHaveLength(2);
    expect(JSON.parse(String(ext.requests[1]!.init.body)).session_id).toBe("sess-3");
    const second = ext.ports[1]!;
    expect(second.session).toBe("sess-3");
    expect(second.readyState).toBe(1);
    expect(window.__infraternalBrowserMeshRoutes?.["w-hide"]).toBe("mesh");
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
    expect(second.readyState).toBe(3);
  });

  test("a browser that adopted a roster anchor while hidden does not reopen through the extension (D491)", async () => {
    let anchor: Uint8Array | undefined;
    const ext = extension();
    const mesh: MeshOpenDeps = { ...inPage([]), trustedAnchor: async () => anchor };
    const mux = await connectBrowserMeshMux({ windowId: "w-adopt", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh, extension: ext } });
    mux.connection.openStream({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => true, onStatus() {} });
    await settle();
    env.setHidden(true);
    anchor = new Uint8Array(32);
    env.setHidden(false);
    await settle();
    await settle();
    expect(ext.requests).toHaveLength(1);
    expect(ext.ports).toHaveLength(1);
    expect(window.__infraternalBrowserMeshRoutes?.["w-adopt"]).toBe("server");
    mux.dispose();
  });

  test("visible again but the extension refuses: the terminal falls back to /v1/ws instead of staying dead", async () => {
    let refuse = false;
    const ext = extension({ admit: (port) => (refuse ? port.refuse() : port.admit()) });
    const mux = await connectBrowserMeshMux({ windowId: "w-wake", hostId: HOST, deps: { enabled: () => true, storage: storage(LINK), mesh: inPage([]), extension: ext } });
    mux.connection.openStream({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => true, onStatus() {} });
    await settle();
    env.setHidden(true);
    refuse = true;
    env.setHidden(false);
    await settle();
    await settle();
    expect(window.__infraternalBrowserMeshRoutes?.["w-wake"]).toBe("server");
    expect(env.serverSockets).toEqual(["wss://tracer.example.test/v1/ws"]);
    mux.dispose();
  });
});
