// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for terminals that ride this browser's extension (#580, #784 U7a, #893): which route a terminal takes,
 * the `unverified` refusal while the extension has no roster check, the ticket request, the typed refusal or
 * in-page signal for each failure, every reason carried from the worker through the content bridge to the page, the
 * Connection Details route, and the close and reopen around a hidden tab. None of them opens `/v1/ws` (D422 as
 * amended). The extension, the server and the page are stand-ins; nothing here loads WebAssembly.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  ExtensionAbsent,
  MESH_REFUSAL_REASONS,
  MeshRefused,
  openExtensionRoute,
  realExtensionDeps,
  requestTerminalTicket,
  type ExtensionAbsence,
  type ExtensionRouteDeps,
  type MeshRefusalReason,
  type TerminalPort,
} from "./browser-extension-terminal";
import { installContentBridge } from "../../browser-extension/src/content-bridge";
import { EXTENSION_CHANNEL } from "../../browser-extension/src/channel";
import type { Port } from "../../browser-extension/src/browser";
import { createMeshTerminalConnection, type MeshOpenDeps, type MeshTerminalState, type TerminalRouteDeps } from "./browser-peer.on-demand";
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
  /** The worker refuses the port: it closes before it opens, with `reason` as the extension's word, if any. */
  refuse(reason = ""): void { this.close(1000, reason); }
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

/**
 * Stand-in extension and server. `answer` decides each ticket reply; `admit` decides whether each socket opens.
 * `checksRoster` defaults to true so the steps after the roster gate can be exercised; the real extension's is false.
 */
function extension(over: {
  answer?: () => Response | Promise<Response>;
  status?: () => Promise<unknown>;
  admit?: (port: FakePort) => void;
  checksRoster?: boolean;
} = {}): ExtensionRouteDeps & { requests: Array<{ url: string; init: RequestInit }>; ports: FakePort[] } {
  const requests: Array<{ url: string; init: RequestInit }> = [];
  const ports: FakePort[] = [];
  return {
    requests,
    ports,
    checksRoster: over.checksRoster ?? true,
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
    /** Record that something opened the server path, and where; every test here expects none. */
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

/** Whether any request went to the extension pin route, which takes a key the server names (#893 S8). */
const askedPin = (ext: { requests: Array<{ url: string }> }): boolean => ext.requests.some(({ url }) => url.includes("/v1/mesh/browser-extension/pin"));

/**
 * A page wired to the real content bridge and the real page socket (`ExtensionTerminalSocket`), with a stand-in worker
 * that ends every terminal port with `closed` and the word `reason` (or none). Returns the deps an open uses and
 * a restore for the globals it replaced.
 */
function bridgedPage(reason: unknown): { deps: ExtensionRouteDeps; restore(): void } {
  const globals = globalThis as unknown as Record<string, unknown>;
  const original = { window: globals.window, document: globals.document, location: globals.location };
  const origin = "https://tracer.example.test";
  let deliver: ((event: MessageEvent) => void) | undefined;
  const pageWindow = {
    location: { origin },
    get top() { return pageWindow; },
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    addEventListener(type: string, listener: (event: MessageEvent) => void) { if (type === "message") deliver = listener; },
    removeEventListener() {},
    // The page's `window.postMessage`, as `tab.ts` and the bridge's presence notice use it.
    postMessage(data: unknown, _origin: string, transfer: MessagePort[] = []) {
      deliver?.({ source: pageWindow, origin, data, ports: transfer } as unknown as MessageEvent);
    },
  };
  globals.window = pageWindow;
  globals.location = { origin, protocol: "https:", host: "tracer.example.test" };
  globals.document = Object.assign(new EventTarget(), { hidden: false });
  const worker = (): Port => {
    let listener: ((message: unknown) => void) | undefined;
    return {
      name: EXTENSION_CHANNEL,
      onMessage: { addListener(next) { listener = next; } },
      onDisconnect: { addListener() {} },
      // The worker refuses the open as soon as it reads it.
      postMessage: () => queueMicrotask(() => listener?.(reason === undefined ? { type: "closed" } : { type: "closed", reason })),
      disconnect() {},
    };
  };
  installContentBridge(pageWindow as unknown as Window, globals.document as Document, { connect: worker }, origin);
  return {
    deps: {
      checksRoster: true,
      fetch: async () => Response.json({ ticket: TICKET }),
      status: async () => ({ id: PROFILE, paused: false }),
      socket: realExtensionDeps.socket,
    },
    restore() { Object.assign(globals, original); },
  };
}

describe("a terminal through the extension (#784 U7a, #893)", () => {
  let env: ReturnType<typeof page>;
  beforeEach(() => { env = page(); });
  afterEach(() => { env.restore(); });

  test("the real extension has no roster check yet (D502)", () => {
    expect(realExtensionDeps.checksRoster).toBe(false);
  });

  test("without a roster check the open refuses unverified before it mints a ticket or asks the extension (#893 S8)", async () => {
    let asked = 0;
    const ext = extension({ checksRoster: false, status: async () => { asked += 1; return { id: PROFILE, paused: false }; } });
    const before = counters()?.ends.unverified ?? 0;
    const error = await openExtensionRoute(PROFILE, HOST, "sess-1", new AbortController().signal, ext).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(MeshRefused);
    expect((error as MeshRefused).reason).toBe("unverified");
    expect(ext.requests).toHaveLength(0);
    expect(asked).toBe(0);
    expect(ext.ports).toHaveLength(0);
    expect(askedPin(ext)).toBe(false);
    expect(env.serverSockets).toHaveLength(0);
    expect(counters()?.ends.unverified).toBe(before + 1);
  });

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
    expect(askedPin(ext)).toBe(false);
  });

  /** One failure case: what happened, the stand-ins, and the typed end it must give. */
  type Failure = [string, Parameters<typeof extension>[0], "refused" | "absent", MeshRefusalReason | ExtensionAbsence];
  const failures: Failure[] = [
    // A refusal is a refusal even when its body happens to look like a ticket.
    ["the server refuses the ticket", { answer: () => Response.json({ ticket: TICKET }, { status: 403 }) }, "refused", "unavailable"],
    ["the server refuses the ticket with a listed reason", { answer: () => Response.json({ reason: "permission" }, { status: 403 }) }, "refused", "permission"],
    ["the server says the session is gone", { answer: () => Response.json({ reason: "session_gone" }, { status: 410 }) }, "refused", "session_gone"],
    ["the server says the device is full", { answer: () => Response.json({ reason: "links_full" }, { status: 503 }) }, "refused", "unavailable"],
    ["the server gives a word that is not on the list", { answer: () => Response.json({ reason: "use_the_server" }, { status: 503 }) }, "refused", "unavailable"],
    ["the server no longer knows the profile (404)", { answer: () => Response.json({ reason: "permission" }, { status: 404 }) }, "absent", "unlinked"],
    ["the ticket request fails on the network", { answer: () => { throw new TypeError("offline"); } }, "refused", "unavailable"],
    ["the reply is not a ticket", { answer: () => Response.json({ ticket: "short" }) }, "refused", "unavailable"],
    ["the extension does not answer", { status: async () => { throw new Error("Browser extension unavailable"); } }, "absent", "missing"],
    ["the extension is paused", { status: async () => ({ id: PROFILE, paused: true }) }, "absent", "paused"],
    ["the extension holds another profile", { status: async () => ({ id: "other", paused: false }) }, "absent", "unlinked"],
    ["the worker closes the socket before it opens, giving no reason", { admit: (port) => port.refuse() }, "refused", "unavailable"],
    ["the worker refuses the socket with a listed reason", { admit: (port) => port.refuse("no_private_route") }, "refused", "no_private_route"],
  ];
  for (const [what, over, kind, reason] of failures) {
    test(`${what}: the open ends ${kind} "${reason}", counted, with no socket left open and no /v1/ws`, async () => {
      const before = counters()?.ends[reason] ?? 0;
      const ext = extension(over);
      const error = await openExtensionRoute(PROFILE, HOST, undefined, new AbortController().signal, ext).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(kind === "refused" ? MeshRefused : ExtensionAbsent);
      expect((error as MeshRefused | ExtensionAbsent).reason).toBe(reason);
      expect(counters()?.ends[reason]).toBe(before + 1);
      expect(counters()?.last).toBe(reason);
      // A ticket goes to the extension only after its check passed, so only a worker refusal ever made a port.
      const workerRefused = what.startsWith("the worker");
      expect(ext.ports).toHaveLength(workerRefused ? 1 : 0);
      if (workerRefused) expect(ext.ports[0]!.readyState).toBe(3);
      expect(askedPin(ext)).toBe(false);
      expect(env.serverSockets).toHaveLength(0);
    });
  }

  test("a cancel while the extension's status answer is pending ends the open at once, uncounted", async () => {
    const ext = extension({ status: () => new Promise(() => undefined) });
    const abort = new AbortController();
    const before = JSON.stringify(counters()?.ends ?? {});
    const route = openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
    await settle();
    abort.abort();
    const error = await route;
    expect((error as DOMException).name).toBe("AbortError");
    expect(ext.ports).toHaveLength(0);
    expect(JSON.stringify(counters()?.ends ?? {})).toBe(before);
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

  test("a port the worker closes in the same task as its admission is a temporary refusal, not a dead terminal", async () => {
    const ext = extension({ admit: (port) => { port.admit(); port.close(1006, ""); } });
    const error = await openExtensionRoute(PROFILE, HOST, undefined, new AbortController().signal, ext).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(MeshRefused);
    expect((error as MeshRefused).reason).toBe("unavailable");
  });

  test("a cancelled open is a cancellation: nothing is counted and the half-open socket closes", async () => {
    const ext = extension({ admit: () => undefined });
    const abort = new AbortController();
    const before = JSON.stringify(counters()?.ends ?? {});
    const route = openExtensionRoute(PROFILE, HOST, undefined, abort.signal, ext).catch((e: unknown) => e);
    await settle();
    abort.abort();
    const error = await route;
    expect((error as DOMException).name).toBe("AbortError");
    expect(ext.ports[0]!.readyState).toBe(3);
    expect(JSON.stringify(counters()?.ends ?? {})).toBe(before);
  });

  /** A stream like a terminal's, so the connection starts asking for its socket. */
  const stream = (hasSession = true) => ({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => hasSession, onStatus() {} });

  /**
   * A terminal window's private connection with `deps`, its stream opened, and every state it reported. Runs under
   * roster-only unless `deps.pinMode` says otherwise (the extension route is reachable only under `server-named`).
   */
  async function terminal(windowId: string, deps: TerminalRouteDeps, sessionId?: string) {
    const states: MeshTerminalState[] = [];
    const mux = createMeshTerminalConnection({ windowId, hostId: HOST, sessionId: () => sessionId, onState: (state) => states.push(state), deps });
    mux.connection.openStream(stream());
    await settle();
    await settle();
    return { ...mux, states };
  }

  /** An anchored in-page peer whose roster lists the device; it records what ran. */
  const anchoredPage = (calls: string[], anchor: () => Uint8Array | undefined = () => new Uint8Array(32)): MeshOpenDeps => ({
    ...inPage(calls),
    trustedAnchor: async () => anchor(),
    rosterKey: async () => { calls.push("roster check"); return { generation: 1, nodeIdentity: new Uint8Array([1]) }; },
  });

  test("with an anchor and no record, the terminal opens on the in-page roster peer and never asks the extension", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await terminal("w-page", { storage: storage(), mesh: anchoredPage(calls), extension: ext });
    expect(calls).toEqual(["roster check", "in-page open"]);
    expect(ext.requests).toHaveLength(0);
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("page");
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
  });

  test("roster-only: a linked extension in a browser without an anchor is refused unverified, with no ticket and no /v1/ws (#893 S7+S8)", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await terminal("w-unverified", { storage: storage(LINK), mesh: inPage(calls), extension: ext });
    expect(mux.states).toEqual([{ kind: "refused", reason: "unverified" }]);
    expect(ext.requests).toHaveLength(0);
    expect(askedPin(ext)).toBe(false);
    expect(ext.ports).toHaveLength(0);
    // Nor did the in-page peer take a key the server names in its place.
    expect(calls).toEqual([]);
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
  });

  test("a linked extension with no roster check is refused unverified even where the rules would allow it (#893 S8)", async () => {
    const calls: string[] = [];
    const ext = extension({ checksRoster: false });
    const mux = await terminal("w-nocheck", { pinMode: "server-named", storage: storage(LINK), mesh: inPage(calls), extension: ext });
    expect(mux.states).toEqual([{ kind: "refused", reason: "unverified" }]);
    expect(ext.requests).toHaveLength(0);
    expect(calls).toEqual([]);
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
  });

  test("with a linked extension, the terminal rides the extension and Connection Details says mesh", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await terminal("w-ext", { pinMode: "server-named", storage: storage(LINK), mesh: inPage(calls), extension: ext });
    expect(calls).toEqual([]);
    expect(ext.requests).toHaveLength(1);
    expect(window.__infraternalBrowserMeshRoutes?.["w-ext"]).toBe("mesh");
    expect(window.__infraternalBrowserMeshPeer?.path).toBe("mesh");
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("extension");
    // The terminal's mux frames go out through the extension port.
    expect(ext.ports[0]!.sent.length).toBeGreaterThan(0);
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
    expect(window.__infraternalBrowserMeshRoutes?.["w-ext"]).toBeUndefined();
    expect(ext.ports[0]!.readyState).toBe(3);
  });

  test("with a roster anchor and a linked extension, the terminal stays on the in-page roster peer (D491)", async () => {
    const calls: string[] = [];
    const ext = extension();
    const mux = await terminal("w-anchor", { pinMode: "server-named", storage: storage(LINK), mesh: anchoredPage(calls), extension: ext });
    expect(calls).toContain("in-page open");
    expect(calls).not.toContain("in-page pin");
    expect(ext.requests).toHaveLength(0);
    expect(ext.ports).toHaveLength(0);
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("page");
    mux.dispose();
  });

  test("a failed first open is a private retry: waiting, no /v1/ws", async () => {
    const ext = extension({ answer: () => new Response("", { status: 500 }) });
    const mux = await terminal("w-fail", { pinMode: "server-named", storage: storage(LINK), mesh: inPage([]), extension: ext });
    expect(mux.states).toEqual([{ kind: "waiting", reason: "unavailable" }]);
    expect(window.__infraternalBrowserMeshRoutes?.["w-fail"]).toBe("waiting");
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
  });

  test("hidden: the extension socket closes; visible again: a fresh ticket and a fresh socket carry the terminal", async () => {
    const ext = extension();
    const mux = await terminal("w-hide", { pinMode: "server-named", storage: storage(LINK), mesh: inPage([]), extension: ext }, "sess-3");
    const first = ext.ports[0]!;

    env.setHidden(true);
    expect(first.readyState).toBe(3);
    expect(window.__infraternalBrowserMeshRoutes?.["w-hide"]).toBe("sleeping");
    // A hidden tab does not open the server path either.
    await settle();
    expect(env.serverSockets).toHaveLength(0);
    expect(ext.requests).toHaveLength(1);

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

  test("a drop while visible never opens /v1/ws: the terminal retries privately (#893 S7+S8)", async () => {
    const ext = extension();
    const before = counters()?.drops ?? 0;
    const mux = await terminal("w-drop", { pinMode: "server-named", storage: storage(LINK), mesh: inPage([]), extension: ext });
    ext.ports[0]!.close(1006, "");
    expect(window.__infraternalBrowserMeshRoutes?.["w-drop"]).toBe("waiting");
    expect(counters()?.drops).toBe(before + 1);
    mux.connection.connectNow();
    await settle();
    await settle();
    expect(ext.requests).toHaveLength(2);
    expect(env.serverSockets).toHaveLength(0);
    expect(window.__infraternalBrowserMeshRoutes?.["w-drop"]).toBe("mesh");
    mux.dispose();
  });

  // Pin audit row 11: this test used to assert the `/v1/ws` fallback; it is flipped.
  test("a browser that adopted a roster anchor while hidden reopens on the in-page roster peer, never /v1/ws (D491, #893 S8 row 11)", async () => {
    let anchor: Uint8Array | undefined;
    const calls: string[] = [];
    const ext = extension();
    const mux = await terminal("w-adopt", { pinMode: "server-named", storage: storage(LINK), mesh: anchoredPage(calls, () => anchor), extension: ext });
    expect(ext.ports).toHaveLength(1);
    env.setHidden(true);
    anchor = new Uint8Array(32);
    env.setHidden(false);
    await settle();
    await settle();
    // No second ticket: the wake went to the in-page roster peer.
    expect(ext.requests).toHaveLength(1);
    expect(ext.ports).toHaveLength(1);
    expect(calls).toEqual(["roster check", "in-page open"]);
    expect(env.serverSockets).toHaveLength(0);
    expect(window.__infraternalBrowserMeshRoutes?.["w-adopt"]).toBe("mesh");
    mux.dispose();
  });

  test("visible again but the extension refuses: the terminal retries privately, never /v1/ws (#893 S7+S8)", async () => {
    let refuse = false;
    const ext = extension({ admit: (port) => (refuse ? port.refuse() : port.admit()) });
    const mux = await terminal("w-wake", { pinMode: "server-named", storage: storage(LINK), mesh: inPage([]), extension: ext });
    env.setHidden(true);
    refuse = true;
    env.setHidden(false);
    await settle();
    await settle();
    expect(mux.states.at(-1)).toEqual({ kind: "waiting", reason: "unavailable" });
    expect(env.serverSockets).toHaveLength(0);
    expect(window.__infraternalBrowserMeshRoutes?.["w-wake"]).toBe("waiting");
    mux.dispose();
  });

  test("a paused extension: that connect uses the in-page peer, never /v1/ws (#893 S7+S8)", async () => {
    const calls: string[] = [];
    const ext = extension({ status: async () => ({ id: PROFILE, paused: true }) });
    const mux = await terminal("w-paused", { pinMode: "server-named", storage: storage(LINK), mesh: inPage(calls), extension: ext });
    // The in-page peer took over; the paused answer itself never surfaces as a state.
    expect(calls).toEqual(["in-page pin", "in-page open"]);
    expect(mux.states).toEqual([{ kind: "open" }]);
    expect(window.__infraternalBrowserMeshPeer?.via).toBe("page");
    expect(env.serverSockets).toHaveLength(0);
    mux.dispose();
  });

  test("roster-only: the same paused extension in a browser without an anchor stops at unverified before asking it", async () => {
    const calls: string[] = [];
    const ext = extension({ status: async () => { calls.push("extension asked"); return { id: PROFILE, paused: true }; } });
    const mux = await terminal("w-paused-ro", { storage: storage(LINK), mesh: inPage(calls), extension: ext });
    expect(calls).toEqual([]);
    expect(mux.states).toEqual([{ kind: "refused", reason: "unverified" }]);
    mux.dispose();
  });
});

describe("every reason crosses the worker, the content bridge and the page socket into admitted() (#893 S8)", () => {
  /** What the worker sends, and the reason the page must see: the list itself, then words that read `unavailable`. */
  const cases: Array<[unknown, MeshRefusalReason]> = [
    ...MESH_REFUSAL_REASONS.map((reason): [unknown, MeshRefusalReason] => [reason, reason]),
    ["links_full", "unavailable"],
    ["use the server", "unavailable"],
    [42, "unavailable"],
    [undefined, "unavailable"],
  ];
  for (const [sent, expected] of cases) {
    test(`the worker says ${JSON.stringify(sent) ?? "nothing"}: the page gets MeshRefused "${expected}"`, async () => {
      const bridged = bridgedPage(sent);
      try {
        const error = await openExtensionRoute(PROFILE, HOST, undefined, new AbortController().signal, bridged.deps).catch((e: unknown) => e);
        expect(error).toBeInstanceOf(MeshRefused);
        expect((error as MeshRefused).reason).toBe(expected);
      } finally {
        bridged.restore();
      }
    });
  }
});
