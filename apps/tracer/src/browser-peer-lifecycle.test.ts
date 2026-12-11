// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal window's private connection over its whole life (#893 S7; plan r2 §3–§4, r6 §4 and the S7 build rows):
 * every connect leases afresh for the window's current session, every failure is a private retry or a refusal, and no
 * terminal ever constructs a `/v1/ws` socket. A stubbed `WebSocket` constructor records every URL; the private peer
 * and the anchor are stand-ins, so nothing here loads WebAssembly or touches the network.
 *
 * The window actions (`retarget`, `openNew`, "Try again", a second window, a restored window) are driven the way
 * `canvas/sessions/live.ts` drives them: by changing the session the window reads and calling `reconnectNow`, or by
 * making another connection.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createMeshTerminalConnection, MeshIdentityStop, type MeshOpenDeps, type MeshTerminalState } from "./browser-peer.on-demand";
import { MeshRefused, type MeshPeerOptions, type MeshPeerSocket } from "../../../packages/browser-peer/src/index";
import { NOT_YET_RETRY_MS } from "./retry-schedule";
import { installFakeIndexedDb } from "../test/fake-indexeddb";

/** The device every window here runs on. */
const HOST = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** A session a restored window attaches to. */
const SESSION = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11";
/** Another session, for a retarget. */
const OTHER_SESSION = "7c1e0b63-72e3-4a48-8b54-3a8d1e5f9b22";

/** The globals the tests replace with stand-ins. */
const globals = globalThis as unknown as Record<string, unknown>;
/** The real globals, put back after each test. */
let original: Record<string, unknown>;
/** Every URL any `new WebSocket(...)` saw. No terminal may add one. */
let constructed: string[];
/** Whether the stand-in page is hidden. */
let hidden: boolean;
/** The page's `visibilitychange` listeners. */
let visibility: Set<() => void>;
/** Retry waits the connection scheduled, in order (never run: the tests ask again by hand). */
let waits: number[];

beforeEach(() => {
  original = { window: globals.window, document: globals.document, location: globals.location, WebSocket: globals.WebSocket };
  constructed = [];
  hidden = false;
  visibility = new Set();
  waits = [];
  globals.WebSocket = class RecordingSocket {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    readyState = 0;
    /** Record the URL; a terminal must never get here. */
    constructor(url: string) { constructed.push(url); }
    send(): void {}
    close(): void { this.readyState = 3; }
  };
  globals.window = {
    setTimeout: (_run: () => void, delay: number) => { waits.push(delay); return waits.length; },
    clearTimeout() {},
    addEventListener() {},
    removeEventListener() {},
  };
  globals.document = {
    get hidden() { return hidden; },
    addEventListener: (type: string, listener: () => void) => { if (type === "visibilitychange") visibility.add(listener); },
    removeEventListener: (type: string, listener: () => void) => { if (type === "visibilitychange") visibility.delete(listener); },
  };
  globals.location = { protocol: "https:", host: "tracer.example.test", origin: "https://tracer.example.test" };
});

afterEach(() => {
  for (const key of Object.keys(original)) {
    if (original[key] === undefined) delete globals[key]; else globals[key] = original[key];
  }
});

/** Flip the page's visibility and tell its listeners. */
function setHidden(next: boolean): void {
  hidden = next;
  for (const listener of [...visibility]) listener();
}

/** Let promise callbacks and queued microtasks run. */
const settle = async (): Promise<void> => { for (let i = 0; i < 4; i += 1) await new Promise((resolve) => setTimeout(resolve, 0)); };

/** A private tunnel as the peer hands it over: open, closable, able to sleep. */
class Tunnel {
  static OPEN = 1;
  readyState = 1;
  binaryType = "";
  onopen: (() => void) | null = null;
  onclose: ((event: { code: number; reason: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: (() => void) | null = null;
  slept = false;
  closed = false;
  /** Bytes the connection sends; ignored. */
  send(): void {}
  /** Put the tunnel to sleep, as a hidden tab does. */
  sleep(): void { this.slept = true; }
  /** The tab woke: the slept tunnel closes. */
  notifyWakeClose(): void { this.close(1000, "tab resumed"); }
  /** Close once and report it, as a relay drop would. */
  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    this.closed = true;
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
  /** No link metrics in these tests. */
  metrics() { return undefined; }
}

/**
 * An anchored in-page peer whose roster lists the device. `answer` decides each open: a tunnel, or a failure to throw.
 * `leases` records the session each lease asked for ("new" for a new shell).
 */
function peer(answer: (options: MeshPeerOptions, n: number) => Tunnel | Error = () => new Tunnel()): MeshOpenDeps & { leases: string[]; tunnels: Tunnel[] } {
  const leases: string[] = [];
  const tunnels: Tunnel[] = [];
  return {
    leases,
    tunnels,
    trustedAnchor: async () => new Uint8Array(108),
    rosterKey: async () => ({ generation: 1, nodeIdentity: new Uint8Array(1984) }),
    firstPin: async () => { throw new Error("a key the server names is never asked for"); },
    open: async (options) => {
      leases.push(options.sessionId ?? "new");
      const result = answer(options, leases.length);
      if (result instanceof Error) throw result;
      tunnels.push(result);
      return result as unknown as MeshPeerSocket;
    },
  };
}

/** A terminal stream, so the connection starts asking. */
const stream = () => ({ onSocketOpen() {}, onWelcome() {}, onFrame() {}, onDisconnected() {}, hasSession: () => true, onStatus() {} });

/** One terminal window: its connection, the session it reads, and the states it heard. */
function windowOf(mesh: MeshOpenDeps, opts: { hostId?: string | undefined; session?: string; id?: string } = {}) {
  const win = { session: opts.session, states: [] as MeshTerminalState[] };
  const made = createMeshTerminalConnection({
    windowId: opts.id ?? "w",
    hostId: "hostId" in opts ? opts.hostId : HOST,
    sessionId: () => win.session,
    onLeaseSession: (id) => { win.session = id; },
    onState: (state) => win.states.push(state),
    deps: { storage: { getItem: () => null }, mesh },
  });
  made.connection.openStream(stream());
  return Object.assign(win, made);
}

describe("no terminal ever opens /v1/ws (#893 S7, pin audit rows 1, 2, 8, 12)", () => {
  test("default terminal never opens /v1/ws", async () => {
    const mesh = peer();
    const w = windowOf(mesh);
    await settle();
    expect(mesh.leases).toEqual(["new"]);
    expect(w.states).toEqual([{ kind: "open" }]);
    expect(constructed).toEqual([]);
    w.dispose();
  });

  test("anchored: lease 503 / relay drop / timeout / wake failure never opens /v1/ws, and each is a private retry, not a stop", async () => {
    // 503 and timeout: the package turns both into MeshRefused("unavailable").
    for (const failure of [new MeshRefused("unavailable", new Error("503")), new MeshRefused("unavailable", new Error("timed out"))]) {
      const mesh = peer(() => failure);
      const w = windowOf(mesh);
      await settle();
      expect(w.states).toEqual([{ kind: "waiting", reason: "unavailable" }]);
      expect(waits.at(-1)).toBe(2000);
      w.dispose();
    }
    // Relay drop: the tunnel closes while in use; the connection leases a fresh one privately.
    const dropMesh = peer();
    const dropped = windowOf(dropMesh);
    await settle();
    dropMesh.tunnels[0]!.close(1006, "");
    dropped.connection.connectNow();
    await settle();
    expect(dropMesh.leases).toEqual(["new", "new"]);
    dropped.dispose();
    // Wake failure: shown again, the fresh lease fails; the window waits and retries privately.
    const wakeMesh = peer((_o, n) => (n === 1 ? new Tunnel() : new MeshRefused("unavailable")));
    const woke = windowOf(wakeMesh, { session: SESSION });
    await settle();
    setHidden(true);
    expect(wakeMesh.tunnels[0]!.slept).toBe(true);
    setHidden(false);
    await settle();
    expect(wakeMesh.leases).toEqual([SESSION, SESSION]);
    expect(woke.states.at(-1)).toEqual({ kind: "waiting", reason: "unavailable" });
    expect(woke.states.some((s) => s.kind === "stopped")).toBe(false);
    woke.dispose();
    expect(constructed).toEqual([]);
  });

  test("second terminal / re-attach / hidden open / embedded never opens /v1/ws", async () => {
    const mesh = peer();
    const first = windowOf(mesh, { id: "w1" });
    const second = windowOf(mesh, { id: "w2" });
    const restored = windowOf(mesh, { id: "w3", session: SESSION });
    await settle();
    // Each terminal has its own lease and tunnel; the restored one attaches to its session.
    expect(mesh.leases).toEqual(["new", "new", SESSION]);
    expect(mesh.tunnels).toHaveLength(3);
    // A window restored in a hidden tab starts parked: no lease until the tab is shown.
    hidden = true;
    const parked = windowOf(mesh, { id: "w4", session: OTHER_SESSION });
    await settle();
    expect(mesh.leases).toHaveLength(3);
    setHidden(false);
    await settle();
    expect(mesh.leases).toEqual(["new", "new", SESSION, OTHER_SESSION]);
    // The server's own device has no private route: "not yet", with no lease at all.
    const embedded = windowOf(mesh, { id: "w5", hostId: undefined });
    await settle();
    expect(embedded.states).toEqual([{ kind: "waiting", reason: "no_private_route" }]);
    expect(waits.at(-1)).toBe(NOT_YET_RETRY_MS);
    expect(mesh.leases).toHaveLength(4);
    for (const w of [first, second, restored, parked, embedded]) w.dispose();
    expect(constructed).toEqual([]);
  });

  test("retarget and openNew lease afresh for the new session, closing the old tunnel; never /v1/ws", async () => {
    const mesh = peer();
    const w = windowOf(mesh, { session: SESSION });
    await settle();
    // retarget: the window now shows another session, then reconnects.
    w.session = OTHER_SESSION;
    w.connection.reconnectNow();
    await settle();
    expect(mesh.tunnels[0]!.closed).toBe(true);
    // openNew: the session is cleared, then the connection reconnects; the lease opens a new shell.
    w.session = undefined;
    w.connection.reconnectNow();
    await settle();
    expect(mesh.leases).toEqual([SESSION, OTHER_SESSION, "new"]);
    expect(mesh.tunnels[1]!.closed).toBe(true);
    w.dispose();
    expect(constructed).toEqual([]);
  });

  test("retry before the first client: Try again asks once, privately", async () => {
    const mesh = peer((_o, n) => (n === 1 ? new MeshRefused("unavailable") : new Tunnel()));
    const w = windowOf(mesh);
    await settle();
    w.connection.reconnectNow();
    await settle();
    expect(mesh.leases).toEqual(["new", "new"]);
    expect(w.states.at(-1)).toEqual({ kind: "open" });
    w.dispose();
    expect(constructed).toEqual([]);
  });
});

describe("what each answer does (#893, plan r2 §3–§4, r5 §1–§2)", () => {
  test("a tunnel failure after the lease, then a retry: exactly 1 opening lease and then attach leases", async () => {
    const mesh = peer((options, n) => {
      options.onLeaseSession?.(SESSION);
      return n === 1 ? new MeshRefused("unavailable") : new Tunnel();
    });
    const w = windowOf(mesh);
    await settle();
    w.connection.connectNow();
    await settle();
    w.connection.reconnectNow();
    await settle();
    expect(mesh.leases).toEqual(["new", SESSION, SESSION]);
    w.dispose();
  });

  test("the backoff: 2, 4, 8, 16, then every 30 s", async () => {
    const mesh = peer(() => new MeshRefused("unavailable"));
    const w = windowOf(mesh);
    await settle();
    for (let i = 0; i < 5; i += 1) { w.connection.connectNow(); await settle(); }
    expect(waits).toEqual([2000, 4000, 8000, 16_000, 30_000, 30_000]);
    w.dispose();
  });

  test("no_private_route: the not-yet state, asked again every 5 minutes", async () => {
    const mesh = peer(() => new MeshRefused("no_private_route"));
    const w = windowOf(mesh);
    await settle();
    expect(w.states).toEqual([{ kind: "waiting", reason: "no_private_route" }]);
    expect(waits).toEqual([NOT_YET_RETRY_MS]);
    w.dispose();
  });

  test("session_gone, account_unconfirmed, permission and device refusals: the refusal, no automatic retry", async () => {
    for (const reason of ["session_gone", "account_unconfirmed", "permission", "host_memory_low", "no_systemd", "no_login", "resource_unavailable"] as const) {
      waits = [];
      const mesh = peer(() => new MeshRefused(reason));
      const w = windowOf(mesh, { session: SESSION });
      await settle();
      expect(w.states).toEqual([{ kind: "refused", reason }]);
      expect(waits).toEqual([]);
      // Input and page activation do not ask again; only the person does.
      w.connection.retryForInput();
      await settle();
      expect(mesh.leases).toHaveLength(1);
      w.dispose();
    }
  });

  test("a device coming back online kicks a waiting window, never a refused or stopped one (#893 Neon r1 P1)", async () => {
    // Refused and stopped: the hint asks nothing, so the refusal stays on screen until the person acts.
    const answers: Error[] = [new MeshRefused("session_gone"), new MeshRefused("permission"), new MeshRefused("unverified"), new MeshRefused("account_unconfirmed"), new MeshRefused("host_memory_low"), new MeshIdentityStop("proof") as unknown as Error];
    for (const answer of answers) {
      const mesh = peer(() => answer);
      const w = windowOf(mesh, { session: SESSION });
      await settle();
      const before = mesh.leases.length;
      w.retryIfWaiting();
      await settle();
      expect(mesh.leases).toHaveLength(before);
      w.dispose();
    }
    // Still trying: the hint asks at once.
    const waiting = peer((_o, n) => (n === 1 ? new MeshRefused("unavailable") : new Tunnel()));
    const w = windowOf(waiting, { session: SESSION });
    await settle();
    w.retryIfWaiting();
    await settle();
    expect(waiting.leases).toEqual([SESSION, SESSION]);
    expect(w.states.at(-1)).toEqual({ kind: "open" });
    w.dispose();
    expect(constructed).toEqual([]);
  });

  test("an identity stop ends the terminal: no retry, no other path", async () => {
    const mesh = peer(() => new MeshIdentityStop("proof") as unknown as Error);
    const w = windowOf(mesh);
    await settle();
    expect(w.states).toEqual([{ kind: "stopped", stop: expect.any(MeshIdentityStop) }]);
    expect(waits).toEqual([]);
    w.dispose();
    expect(constructed).toEqual([]);
  });

  test("unverified waits with no timer, and asks again when this browser gains an anchor", async () => {
    const previous = globals.indexedDB;
    const { wipe } = installFakeIndexedDb();
    const roster = await import("./roster-anchor.on-demand");
    try {
      let anchored = false;
      const mesh = { ...peer(), trustedAnchor: async () => (anchored ? new Uint8Array(108) : undefined) };
      const leases = mesh.leases;
      const w = windowOf(mesh);
      await settle();
      expect(w.states).toEqual([{ kind: "refused", reason: "unverified" }]);
      expect(waits).toEqual([]);
      expect(leases).toEqual([]);
      anchored = true;
      const anchor = new Uint8Array(108);
      anchor.set([0x49, 0x52, 0x50, 0x31]);
      anchor.fill(1, 4, 100);
      await roster.adoptAnchor(anchor);
      await settle();
      expect(leases).toEqual(["new"]);
      expect(w.states.at(-1)).toEqual({ kind: "open" });
      w.dispose();
    } finally {
      // The anchor store caches its open database: close this fake so later test files open their own.
      wipe();
      if (previous === undefined) delete globals.indexedDB; else globals.indexedDB = previous;
    }
  });
});
