/** Exercises viewer/control ownership through public stream operations without a decoder or DOM renderer [D208,D232]. */
import { afterAll, beforeAll, expect, test } from "bun:test";
import type { StreamHandler } from "../../connection";
import { MAX_VIDEO_BYTES, SCREEN_SESSION_LOST, type VideoInput } from "../../../../../packages/protocol/src/desktop";
import type { WireFrame } from "../../../../../packages/protocol/src/codec";
import { AppStream, MAX_HANDOFF_UNITS, parseStatus, type StreamOptions } from "./stream";
import type { FromWorker, ToWorker } from "./worker-protocol";
import { describe, type ControlState } from "./status";

const originals = new Map<string, PropertyDescriptor | undefined>();
let bindingPrototype: object;
beforeAll(async () => {
  class Canvas { className = ""; width = 2; height = 2; transferControlToOffscreen() { return {}; } }
  const globals = { window: globalThis, document: { createElement: () => new Canvas() }, HTMLCanvasElement: Canvas,
    OffscreenCanvas: class {}, VideoDecoder: class {}, EncodedVideoChunk: class {}, Worker: class {},
    matchMedia: () => ({ matches: false }) };
  for (const [key, value] of Object.entries(globals)) {
    originals.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  bindingPrototype = (await import("./window-body")).AppBinding.prototype;
});
afterAll(() => {
  for (const [key, descriptor] of originals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

/** Makes a reattachable stream and records frames without running the worker. */
async function fixture(deferControl = false, onControl: (control: ControlState) => void = () => undefined, recoverMs?: number, hooks: { inventory?: () => Promise<Record<string, unknown>>; diagnoseMs?: number; dropped?: boolean } = {}) {
  const states: string[] = [];
  const shapes: number[] = [];
  const cursors: Array<string | undefined> = [];
  let controlReply: ((allowed: boolean) => void) | undefined;
  let next = 1;
  let controller: number | undefined;
  let clockReply: ((value: Record<string, unknown>) => void) | undefined;
  const handlers = new Map<number, StreamHandler>();
  const frames: Array<{ id: number; frame: WireFrame }> = [];
  const actions: string[] = [];
  const closed: number[] = [];
  const chunks: Extract<ToWorker, { t: "chunk" }>[] = [];
  const worker = {
    postMessage(message: ToWorker) { if (message.t === "chunk") chunks.push(message); },
    terminate() {},
    onerror: null as ((event: Event) => void) | null,
    onmessage: null as ((event: { data: FromWorker }) => void) | null,
  };
  const connection: StreamOptions["connection"] = {
    // `hooks.dropped` turns the page's own link off after the start, the way a phone in the background loses it.
    get isWelcomed() { return !hooks.dropped; }, onWelcome: () => () => undefined,
    async call(action, input) {
      actions.push(action);
      if (action === "desktop.session.start") return { session_id: "00000000-0000-0000-0000-000000000146" };
      if (action === "desktop.session.control") {
        if (deferControl) await new Promise<void>((resolve, reject) => { controlReply = allowed => allowed ? resolve() : reject(new Error("refused")); });
        controller = Number(input.stream_id); return {};
      }
      if (action === "desktop.windows" && hooks.inventory) return hooks.inventory();
      if (action === "desktop.session.clock" || action === "desktop.session.status") return new Promise(resolve => { clockReply = resolve; });
      return {};
    },
    openStream(handler) { const id = next; next += 2; handlers.set(id, handler); queueMicrotask(() => handler.onWelcome(false)); return id; },
    closeStream(id) { closed.push(id); handlers.delete(id); if (controller === id) controller = undefined; },
    send(id, frame) { frames.push({ id, frame }); return true; },
  };
  const stream = new AppStream({ connection, hostId: "host", target: { type: "screen", displayId: 1 }, coarse: false,
    events: { state(state) { states.push(state.kind); }, control: onControl, picture() {}, surface() {}, shape(aspect) { shapes.push(aspect); }, cursor(shape) { cursors.push(shape?.id); } },
    makeWorker: () => worker as unknown as Worker, ...(recoverMs === undefined ? {} : { recoverMs }), ...(hooks.diagnoseMs === undefined ? {} : { diagnoseMs: hooks.diagnoseMs }) });
  await stream.open({ width: 800, height: 600, density: 1 });
  stream.setVisible(true);
  await Promise.resolve();
  return { stream, states, shapes, cursors, frames, actions, closed, handlers, worker, chunks, controller: () => controller, answerControl: (allowed: boolean) => controlReply?.(allowed), reply: (value: Record<string, unknown>) => clockReply?.(value) };
}

interface BindingProbe {
  queued: VideoInput[];
  send(input: VideoInput): void;
  paintControl(control: ControlState): void;
}

function bindingProbe(stream: AppStream): BindingProbe {
  return Object.assign(Object.create(bindingPrototype), {
    stream, queued: [], disposed: false, activeNow: true, justActivated: false,
    lastState: { kind: "live" }, o: { machine: "fixture" },
    // The pill's mark is DOM work these input tests do not exercise.
    paintPillMark() {},
  }) as BindingProbe;
}

test("retry after a decoder failure stops the previous native session", async () => {
  const f = await fixture();
  try {
    f.worker.onerror?.(new Event("error"));
    expect(f.stream.current.kind).toBe("failed");
    f.stream.retry({ width: 800, height: 600, density: 1 });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(2);
    // Viewer Close only detaches: the server retains capture independently.
    // A retry must retire the old source before replacing its only session ID.
    expect(f.actions.filter(action => action === "desktop.session.stop")).toHaveLength(1);
  } finally { f.stream.dispose(); }
});

test("server Close unregisters its app-window handler before disposal", async () => {
  const f = await fixture();
  try {
    expect([...f.handlers.keys()]).toEqual([1]);
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
    await new Promise<void>(resolve => setImmediate(resolve));
    f.stream.dispose();
    // MuxConnection dispatches Close to the registered handler; only
    // closeStream removes that handler from the page's shared stream table.
    expect([...f.handlers.keys()]).toEqual([]);
  } finally { f.stream.dispose(); }
});

/** A confirmed native close must retire a reattached viewer even when its cached picture was live. */
test("authoritative window retirement after reconnect clears the viewer and worker", async () => {
  const f = await fixture();
  try {
    const viewer = f.handlers.get(1)!;
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    viewer.onDisconnected(false);
    viewer.onWelcome(true);
    viewer.onFrame({ type: "Close", code: 4410, reason: "window closed" }, new Uint8Array(), 0);
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    expect(f.stream.current.kind).toBe("closed");
    expect(f.handlers.size).toBe(0);
    expect(f.actions).not.toContain("desktop.windows");
  } finally { f.stream.dispose(); }
});

/** The console-user Close code has its own state. Unknown codes follow diagnosis (#146). */
test("a Close with the console-user code says why; an unknown code is only a failure to diagnose", async () => {
  const f = await fixture();
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4411, reason: "console user changed" }, new Uint8Array(), 0);
    expect(f.stream.current).toEqual({ kind: "closed", why: "console-user-changed" });
    expect(f.handlers.size).toBe(0);
  } finally { f.stream.dispose(); }
  const g = await fixture();
  try {
    g.handlers.get(1)!.onFrame({ type: "Close", code: 4413, reason: "something new" }, new Uint8Array(), 0);
    expect(g.stream.current.kind).not.toBe("closed");
  } finally { g.stream.dispose(); }
});

test("a lost screen session offers one reconnect that opens a new session", async () => {
  const f = await fixture();
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: SCREEN_SESSION_LOST, reason: "screen session lost" }, new Uint8Array(), 0);
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
    expect(describe(f.stream.current, { app: "Figma", machine: "studio-mac", screen: true }).card?.action).toEqual({ label: "Reconnect", id: "retry" });
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(1);
    f.stream.retry({ width: 800, height: 600, density: 1 });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(2);
  } finally { f.stream.dispose(); }
});

/** A worker that never runs cannot accumulate access units, even across a socket reconnect. */
test("stalled worker handoff stays within one maximum access unit and resumes on a keyframe", async () => {
  const f = await fixture();
  try {
    const viewer = f.handlers.get(1)!;
    const bytes = new Uint8Array(MAX_VIDEO_BYTES);
    const deliver = (sequence: number, keyframe: boolean, payload = bytes) => viewer.onFrame({
      type: "Desktop", message: { kind: "video", sequence: BigInt(sequence), captureNs: 0n, keyframe, bytes: payload },
    }, new Uint8Array(), 0);
    deliver(1, true);
    for (let sequence = 2; sequence <= 20; sequence++) deliver(sequence, false, bytes.subarray(0, 1));
    viewer.onDisconnected(false);
    viewer.onWelcome(true);
    deliver(21, true);
    expect(f.chunks.map(chunk => chunk.sequence)).toEqual([1]);
    f.worker.onmessage?.({ data: { t: "admitted", bytes: MAX_VIDEO_BYTES } });
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "repair")).toBe(true);
    deliver(22, false);
    deliver(23, true);
    expect(f.chunks.map(chunk => chunk.sequence)).toEqual([1, 23]);
    f.worker.onmessage?.({ data: { t: "admitted", bytes: MAX_VIDEO_BYTES } });
    const tiny = bytes.subarray(0, 1);
    for (let sequence = 24; sequence <= 1000; sequence++) deliver(sequence, sequence === 24, tiny);
    // The credit admits one stall's burst of small deltas (MAX_HANDOFF_UNITS), then nothing more until the worker answers.
    expect(f.chunks.map(chunk => chunk.sequence)).toEqual([1, 23, ...Array.from({ length: MAX_HANDOFF_UNITS }, (_, i) => 24 + i)]);
  } finally { f.stream.dispose(); }
});

test("retry after server Close stops the retained native capture before replacement", async () => {
  const f = await fixture();
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4403, reason: "stream unavailable" }, new Uint8Array(), 0);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.stop")).toHaveLength(0);
    f.stream.retry({ width: 800, height: 600, density: 1 });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.stop")).toHaveLength(1);
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(2);
    expect(f.actions.indexOf("desktop.session.stop")).toBeLessThan(f.actions.lastIndexOf("desktop.session.start"));
  } finally { f.stream.dispose(); }
});

test("disposal after server Close releases the retired viewer's native capture", async () => {
  const f = await fixture();
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4403, reason: "stream unavailable" }, new Uint8Array(), 0);
    await new Promise<void>(resolve => setImmediate(resolve));
    f.stream.dispose();
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.stop")).toHaveLength(1);
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(1);
  } finally { f.stream.dispose(); }
});

test("viewing never sends controller-only resize before acquisition", async () => {
  const f = await fixture();
  try {
    expect(f.frames.filter(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size")).toHaveLength(0);
    expect(f.controller()).toBeUndefined();
    f.stream.resize({ width: 1000, height: 600, density: 1 });
    await Promise.resolve(); await Promise.resolve();
    expect(f.controller()).toBe(1);
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size" && frame.message.width === 1000)).toBe(true);
  } finally { f.stream.dispose(); }
});

test("resizing the card follows on the machine but never shows control (D208 A2, A3)", async () => {
  const seen: ControlState["kind"][] = [];
  const f = await fixture(false, (control) => seen.push(control.kind));
  try {
    f.stream.resize({ width: 1000, height: 600, density: 1 });
    await new Promise<void>(resolve => setImmediate(resolve));
    // The real window follows: the size reached the machine under the size-only lease ...
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size" && frame.message.width === 1000)).toBe(true);
    // ... and nothing on the page was told about control: no badge, no "controlled", no "requesting".
    expect(seen).toEqual([]);
    expect(f.stream.controlState.kind).toBe("none");
    // A second resize reuses the lease: it is one more size, not another handover.
    f.stream.resize({ width: 1200, height: 600, density: 1 });
    await Promise.resolve();
    expect(f.actions.filter(action => action === "desktop.session.control")).toHaveLength(1);
    expect(f.frames.filter(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size" && frame.message.width === 1200)).toHaveLength(1);
    // Letting go ends the lease with the rest of control.
    f.stream.releaseControl();
    expect(f.closed.length).toBeGreaterThan(0);
  } finally { f.stream.dispose(); }
});

test("a refused size-only lease is silent: the person never asked to control", async () => {
  const seen: ControlState["kind"][] = [];
  const f = await fixture(true, (control) => seen.push(control.kind));
  try {
    f.stream.resize({ width: 1000, height: 600, density: 1 });
    f.answerControl(false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(seen).toEqual([]);
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size")).toBe(false);
  } finally { f.stream.dispose(); }
});

test("a refused size-only lease never delays the person's own control", async () => {
  const f = await fixture(true);
  try {
    // The size-only lease is refused (the machine may not have registered the viewer yet) ...
    f.stream.resize({ width: 1000, height: 600, density: 1 });
    f.answerControl(false);
    await new Promise<void>(resolve => setImmediate(resolve));
    // ... and a real click right after still takes control at once, instead of waiting out a retry window.
    const taking = f.stream.takeControl();
    f.answerControl(true);
    expect(await taking).toBe(true);
    expect(f.stream.controlState.kind).toBe("controlled");
  } finally { f.stream.dispose(); }
});

test("a drag's looking sizes do not hide its final size: the settle is compared with what the machine was told", async () => {
  const f = await fixture();
  try {
    // The box passes through sizes while the person drags (the observer only looks) ...
    f.stream.resize({ width: 900, height: 600, density: 1 }, false);
    f.stream.resize({ width: 1000, height: 600, density: 1 }, false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions).not.toContain("desktop.session.control");
    // ... and when the drag settles by hand, the final size (already seen) still reaches the machine, quietly.
    f.stream.resize({ width: 1000, height: 600, density: 1 }, true);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size" && frame.message.width === 1000)).toBe(true);
    expect(f.stream.controlState.kind).toBe("none");
  } finally { f.stream.dispose(); }
});

test("a size-only lease that lands after the window was let go of is withdrawn, not kept", async () => {
  const f = await fixture(true);
  try {
    f.stream.resize({ width: 1000, height: 600, density: 1 });
    // The window is left while the lease call is still in flight (nothing is held yet, so release has nothing to withdraw) ...
    f.stream.releaseControl();
    f.answerControl(true);
    await new Promise<void>(resolve => setImmediate(resolve));
    // ... so when the lease lands, no size is pushed under it and the viewer is retired, which withdraws the lease.
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size")).toBe(false);
    expect(f.closed).toContain(1);
    expect(f.controller()).toBeUndefined();
  } finally { f.stream.dispose(); }
});

test("a size the box took while the start waited for the connection counts as told to the machine", async () => {
  const frames: string[] = [];
  const connection: StreamOptions["connection"] = {
    isWelcomed: true, onWelcome: () => () => undefined,
    async call(action) { frames.push(action); return action === "desktop.session.start" ? { session_id: "00000000-0000-0000-0000-000000000146" } : {}; },
    openStream(handler) { queueMicrotask(() => handler.onWelcome(false)); return 1; }, closeStream() {},
    send() { return true; },
  };
  const worker = { postMessage() {}, terminate() {}, onerror: null as ((event: Event) => void) | null };
  const stream = new AppStream({ connection, hostId: "host", target: { type: "screen", displayId: 1 }, coarse: false,
    events: { state() {}, control() {}, picture() {}, surface() {}, shape() {} }, makeWorker: () => worker as unknown as Worker });
  try {
    stream.setVisible(true); // on screen, so the stream attaches as soon as it starts (and a lease could be asked for)
    const opening = stream.open({ width: 800, height: 600, density: 1 });
    // The box moves (only looked at) before the start is sent; the start carries the new size ...
    stream.resize({ width: 900, height: 600, density: 1 }, false);
    await opening;
    await new Promise<void>(resolve => setImmediate(resolve));
    // ... so a hand resize to that very size has nothing to tell the machine: no lease is asked for.
    stream.resize({ width: 900, height: 600, density: 1 }, true);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(frames).toContain("desktop.session.start");
    expect(frames).not.toContain("desktop.session.control");
  } finally { stream.dispose(); }
});

test("following the machine's own shape sends no size at all (looking never moves it)", async () => {
  const f = await fixture();
  try {
    f.stream.resize({ width: 1000, height: 600, density: 1 }, false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions).not.toContain("desktop.session.control");
    expect(f.frames.some(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size")).toBe(false);
  } finally { f.stream.dispose(); }
});

test("a resize queued during control confirmation reaches the machine before pending input", async () => {
  let binding: BindingProbe | undefined;
  let resize: (() => void) | undefined;
  const f = await fixture(true, (control) => {
    // The size change is queued just before the binding's drain microtask to
    // model a resize already observed while control approval is settling.
    if (control.kind === "controlled") queueMicrotask(() => resize?.());
    binding?.paintControl(control);
  });
  try {
    binding = bindingProbe(f.stream);
    const worker = f.worker as unknown as { onmessage: (event: { data: unknown }) => void };
    worker.onmessage({ data: { t: "first", width: 800, height: 600 } });
    await new Promise<void>(resolve => setImmediate(resolve));
    resize = () => f.stream.resize({ width: 1000, height: 600, density: 1 });

    binding.send({ kind: "text", scalar: 97 });
    expect(binding.queued).toEqual([{ kind: "text", scalar: 97 }]);
    f.answerControl(true);
    await new Promise<void>(resolve => setImmediate(resolve));

    const messages = f.frames
      .map(({ frame }) => frame.type === "Desktop" ? frame.message : undefined)
      .filter((message) => message?.kind === "size" || message?.kind === "input");
    expect(messages.map((message) => message?.kind)).toEqual(["size", "size", "input"]);
    expect(messages[0]).toMatchObject({ kind: "size", width: 800, height: 600 });
    expect(messages[1]).toMatchObject({ kind: "size", width: 1000, height: 600 });
    expect(binding.queued).toHaveLength(0);
  } finally { f.stream.dispose(); }
});

test("letting go retires the native lease and reattaches the same source for viewing", async () => {
  const f = await fixture();
  try {
    expect(await f.stream.takeControl()).toBe(true);
    f.stream.releaseControl(); await Promise.resolve();
    expect(f.controller()).toBeUndefined();
    expect(f.closed).toEqual([1]);
    expect([...f.handlers.keys()]).toEqual([3]);
    expect(f.actions.filter(a => a === "desktop.session.start")).toHaveLength(1);
    expect(f.actions).not.toContain("desktop.session.stop");
  } finally { f.stream.dispose(); }
});

test("local priority reads native clock and a stale reply cannot reacquire released control", async () => {
  const f = await fixture();
  try {
    await f.stream.takeControl();
    f.stream.sendInput({ kind: "text", scalar: 97 });
    expect(f.actions).toContain("desktop.session.clock");
    f.stream.releaseControl();
    f.reply({ input: { pause_remaining_ms: 2000 } });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.stream.controlState.kind).toBe("none");
  } finally { f.stream.dispose(); }
});

test("missing Accessibility keeps the picture and turns control view-only instead of ending the stream (#615)", async () => {
  const f = await fixture();
  try {
    expect(await f.stream.takeControl()).toBe(true);
    const before = f.stream.current;
    f.stream.sendInput({ kind: "text", scalar: 97 });
    f.reply({ state: "permission_missing", permission: "accessibility" });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.stream.current).toEqual(before);
    expect(f.stream.controlState).toEqual({ kind: "view-only", why: "accessibility" });
    expect(f.controller()).toBeUndefined();
  } finally { f.stream.dispose(); }
});

test("after Accessibility is allowed, a click past the cooldown takes control again in the same window (#615)", async () => {
  const realNow = performance.now.bind(performance);
  // Bun keeps now() as an own property of performance, so the original descriptor is put back afterwards.
  const nowDescriptor = Object.getOwnPropertyDescriptor(performance, "now");
  let skew = 0;
  const f = await fixture();
  try {
    Object.defineProperty(performance, "now", { configurable: true, value: () => realNow() + skew });
    const binding = bindingProbe(f.stream);
    expect(await f.stream.takeControl()).toBe(true);
    f.stream.sendInput({ kind: "text", scalar: 97 });
    f.reply({ state: "permission_missing", permission: "accessibility" });
    await new Promise<void>(resolve => setImmediate(resolve));
    const asked = () => f.actions.filter((action) => action === "desktop.session.control").length;
    expect(asked()).toBe(1);
    binding.send({ kind: "text", scalar: 98 });
    expect(asked()).toBe(1);
    expect(f.stream.controlState).toEqual({ kind: "view-only", why: "accessibility" });
    skew = 16_000;
    binding.send({ kind: "text", scalar: 99 });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(asked()).toBe(2);
    expect(f.stream.controlState.kind).toBe("controlled");
  } finally {
    if (nowDescriptor) Object.defineProperty(performance, "now", nowDescriptor);
    else Reflect.deleteProperty(performance, "now");
    f.stream.dispose();
  }
});

test("missing Screen Recording still ends the stream with the permission card", async () => {
  const f = await fixture();
  try {
    expect(await f.stream.takeControl()).toBe(true);
    f.stream.sendInput({ kind: "text", scalar: 97 });
    f.reply({ state: "permission_missing", permission: "screen_recording" });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.stream.current).toEqual({ kind: "permission", what: "Screen Recording" });
  } finally { f.stream.dispose(); }
});

test("native local-input priority pauses control and release clears that state", async () => {
  const f = await fixture();
  try {
    await f.stream.takeControl();
    f.stream.sendInput({ kind: "text", scalar: 97 });
    f.reply({ input: { pause_remaining_ms: 2000, control_visible: true } });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.stream.controlState.kind).toBe("paused");
    expect(f.stream.sendInput({ kind: "text", scalar: 98 })).toBe(false);
    f.stream.releaseControl();
    expect(f.stream.controlState.kind).toBe("none");
    expect(f.controller()).toBeUndefined();
  } finally { f.stream.dispose(); }
});


test("a retired viewer's late control refusal does not throttle its replacement", async () => {
  const f = await fixture(true);
  try {
    const old = f.stream.takeControl();
    f.stream.releaseControl();
    await Promise.resolve();
    f.answerControl(false);
    expect(await old).toBe(false);
    const replacement = f.stream.takeControl();
    expect(f.actions.filter(action => action === "desktop.session.control")).toHaveLength(2);
    f.answerControl(true);
    expect(await replacement).toBe(true);
    expect(f.controller()).toBe(3);
  } finally { f.stream.dispose(); }
});

test("control held before a dropped connection comes back by itself on reconnect", async () => {
  const f = await fixture();
  try {
    expect(await f.stream.takeControl()).toBe(true);
    const id = [...f.handlers.keys()][0]!;
    f.handlers.get(id)!.onDisconnected(false);
    expect(f.stream.controlState.kind).toBe("none");
    // The socket reconnects: the same viewer is welcomed again, with no click from the person.
    f.handlers.get(id)!.onWelcome(false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.control")).toHaveLength(2);
    expect(f.stream.controlState.kind).toBe("controlled");
  } finally { f.stream.dispose(); }
});

/** An automatic control renewal and the resulting canvas refit preserve a local Mac resize. */
test("reconnecting renews control without replaying geometry", async () => {
  const f = await fixture();
  const sizes = () => f.frames.filter(({ frame }) => frame.type === "Desktop" && frame.message.kind === "size");
  try {
    expect(await f.stream.takeControl()).toBe(true);
    expect(sizes()).toHaveLength(1);
    const handler = f.handlers.get(1)!;
    handler.onDisconnected(false);
    handler.onWelcome(false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.stream.controlState.kind).toBe("controlled");
    expect(sizes()).toHaveLength(1);
    f.stream.resize({ width: 940, height: 500, density: 1 }, false);
    expect(sizes()).toHaveLength(1);
    f.stream.resize({ width: 980, height: 500, density: 1 }, true);
    expect(sizes()).toHaveLength(2);
  } finally { f.stream.dispose(); }
});

test("control given back by the person is not taken again on reconnect", async () => {
  const f = await fixture();
  try {
    expect(await f.stream.takeControl()).toBe(true);
    f.stream.releaseControl();
    await new Promise<void>(resolve => setImmediate(resolve));
    const id = [...f.handlers.keys()].at(-1)!;
    f.handlers.get(id)!.onDisconnected(false);
    f.handlers.get(id)!.onWelcome(false);
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.control")).toHaveLength(1);
    expect(f.stream.controlState.kind).toBe("none");
  } finally { f.stream.dispose(); }
});

test("the machine's window shape is read from its capture rectangle", () => {
  expect(parseStatus({ capture_rect: { x: 41, y: 46, width: 2502, height: 1378 } }).shape).toBeCloseTo(2502 / 1378, 6);
  expect(parseStatus({ capture_rect: { width: 0, height: 10 } }).shape).toBeUndefined();
  expect(parseStatus({ capture_rect: { width: "wide", height: 10 } }).shape).toBeUndefined();
  expect(parseStatus({}).shape).toBeUndefined();
  // A window that follows the canvas window's size has no shape of its own to impose.
  expect(parseStatus({ reason: "following", capture_rect: { width: 1600, height: 900 } }).shape).toBeUndefined();
});

test("a live picture learns the remote window's shape without control, and again when it changes", async () => {
  const f = await fixture();
  try {
    const worker = f.worker as unknown as { onmessage: (event: { data: unknown }) => void };
    worker.onmessage({ data: { t: "first", width: 800, height: 600 } });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions).toContain("desktop.session.clock");
    f.reply({ state: "on", capture_rect: { x: 0, y: 0, width: 1600, height: 900 } });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.shapes).toEqual([1600 / 900]);
  } finally { f.stream.dispose(); }
});

test("the machine's pointer shape reaches the window once per change and is reset when control is given back", async () => {
  const f = await fixture();
  try {
    await f.stream.takeControl();
    f.stream.sendInput({ kind: "mouse", x: 1, y: 1, button: 0, state: 0, modifiers: 0 });
    const arrow = { id: "00000000000000a1", png: "iVBORw0KGgo=", hot_x: 1, hot_y: 1, scale: 2, width: 32, height: 32 };
    f.reply({ state: "on", cursor: arrow });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.cursors).toEqual(["00000000000000a1"]);
    // A reply without a shape (an older helper) changes nothing; a malformed one is ignored too.
    f.stream.sendInput({ kind: "mouse", x: 2, y: 2, button: 0, state: 0, modifiers: 0 });
    f.reply({ state: "on", cursor: { ...arrow, id: "bad" } });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.cursors).toEqual(["00000000000000a1"]);
    f.stream.releaseControl();
    expect(f.cursors).toEqual(["00000000000000a1", undefined]);
  } finally { f.stream.dispose(); }
});

/** The machine's agent restarted: the server never said so, so the page asks again and gives up after one short wait (J1814). */
test("a machine that comes back with no picture ends the session and offers Reconnect, with no timer before it", async () => {
  const f = await fixture(false, () => undefined, 20);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    expect(f.stream.current.kind).toBe("live");
    // Dropping and healthy presence arm nothing: only the return of a machine that was seen offline does.
    f.stream.hostChanged({ online: true });
    expect(f.stream.current.kind).toBe("live");
    f.stream.hostChanged({ online: false });
    expect(f.stream.current.kind).toBe("reconnecting");
    f.stream.hostChanged({ online: true });
    expect(f.handlers.size).toBe(1);
    expect(f.closed).toEqual([1]);
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
    expect(describe(f.stream.current, { app: "", machine: "studio-mac", screen: true }).card?.action).toEqual({ label: "Reconnect", id: "retry" });
    expect(f.handlers.size).toBe(0);
    f.stream.retry({ width: 800, height: 600, density: 1 });
    await new Promise<void>(resolve => setImmediate(resolve));
    expect(f.actions.filter(action => action === "desktop.session.start")).toHaveLength(2);
  } finally { f.stream.dispose(); }
});

test("a machine that comes back and still serves the session returns to live without an ended card", async () => {
  const f = await fixture(false, () => undefined, 40);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    f.stream.hostChanged({ online: false });
    f.stream.hostChanged({ online: true });
    await Promise.resolve();
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    await new Promise<void>(resolve => setTimeout(resolve, 80));
    expect(f.stream.current.kind).toBe("live");
    expect(f.states).not.toContain("closed");
  } finally { f.stream.dispose(); }
});

test("the server's own Close during recovery wins and no later timer overwrites it", async () => {
  const f = await fixture(false, () => undefined, 20);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    f.stream.hostChanged({ online: false });
    f.stream.hostChanged({ online: true });
    await Promise.resolve();
    const viewer = [...f.handlers.values()][0]!;
    viewer.onFrame({ type: "Close", code: 4411, reason: "console user changed" }, new Uint8Array(), 0);
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current).toEqual({ kind: "closed", why: "console-user-changed" });
  } finally { f.stream.dispose(); }
});

/** J1824: hiding and showing the window during recovery must not lose the wait, and a hidden window arms nothing. */
test("hide and show during recovery still ends the session after the wait that starts at the new attach", async () => {
  const f = await fixture(false, () => undefined, 40);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    f.stream.hostChanged({ online: false });
    f.stream.hostChanged({ online: true });
    await Promise.resolve();
    f.stream.setVisible(false);
    await new Promise<void>(resolve => setTimeout(resolve, 80));
    expect(f.stream.current.kind).not.toBe("closed");
    f.stream.setVisible(true);
    await Promise.resolve();
    await new Promise<void>(resolve => setTimeout(resolve, 80));
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
  } finally { f.stream.dispose(); }
});

/** J1824: showing a window while the host is still offline arms no wait: nothing can answer yet. */
test("showing a window while the machine is still offline waits for the machine, not a timer", async () => {
  const f = await fixture(false, () => undefined, 20);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    f.stream.setVisible(false);
    f.stream.hostChanged({ online: false });
    f.stream.setVisible(true);
    await Promise.resolve();
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current.kind).not.toBe("closed");
    f.stream.hostChanged({ online: true });
    await Promise.resolve();
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
  } finally { f.stream.dispose(); }
});

/** J1824: a machine that goes offline and comes back while the window is hidden still gets its recovery wait, from the attach when it is shown. */
test("a machine that returns while the window is hidden is waited for from the attach on show", async () => {
  const f = await fixture(false, () => undefined, 30);
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    f.stream.setVisible(false);
    f.stream.hostChanged({ online: false });
    f.stream.hostChanged({ online: true });
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current.kind).not.toBe("closed"); // hidden: no Attach was sent, so no wait runs
    f.stream.setVisible(true);
    await Promise.resolve();
    expect(f.stream.current.kind).not.toBe("closed"); // the wait has only just started
    await new Promise<void>(resolve => setTimeout(resolve, 60));
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
  } finally { f.stream.dispose(); }
});

/**
 * A Close with no end reason (the server lost the machine and ended this viewer) must not leave a live window saying "live" while
 * the machine's inventory is awaited: a restarting machine may never answer it (J1807, Chromium stayed live for 35 s). The window
 * stops saying "live" at once, and a silent machine ends as unreachable with a Try again card.
 */
test("a Close without a reason leaves live at once, and a silent machine ends as unreachable", async () => {
  const f = await fixture(false, () => undefined, undefined, { inventory: () => new Promise<Record<string, unknown>>(() => undefined), diagnoseMs: 30 });
  try {
    f.worker.onmessage?.({ data: { t: "first", width: 64, height: 48 } });
    expect(f.stream.current.kind).toBe("live");
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
    expect(f.stream.current.kind).toBe("reconnecting");
    await new Promise<void>((resolve) => setTimeout(resolve, 80));
    expect(f.stream.current).toEqual({ kind: "failed", reason: "unreachable" });
    expect(describe(f.stream.current, { app: "Figma", machine: "studio-mac", screen: true }).card?.action).toEqual({ label: "Try again", id: "retry" });
  } finally { f.stream.dispose(); }
});

test("a Close without a reason from a machine that answers and still lists the screen says the session ended", async () => {
  const f = await fixture(false, () => undefined, undefined, { inventory: async () => ({ windows: [], displays: [{ display_id: 1, backing_scale: 2, pixel_width: 2880, pixel_height: 1800 }], permission_state: { screen_recording: true } }), diagnoseMs: 30 });
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
    await new Promise<void>((resolve) => setTimeout(resolve, 20));
    expect(f.stream.current).toEqual({ kind: "closed", why: "session-lost" });
    expect(describe(f.stream.current, { app: "Figma", machine: "studio-mac", screen: true }).card?.action).toEqual({ label: "Reconnect", id: "retry" });
  } finally { f.stream.dispose(); }
});

test("a Close without a reason from a machine that answers still names the cause", async () => {
  const f = await fixture(false, () => undefined, undefined, { inventory: async () => ({ windows: [], screens: [], permissions: {} }), diagnoseMs: 30 });
  try {
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
    await new Promise<void>((resolve) => setTimeout(resolve, 20));
    expect(f.stream.current.kind).toBe("closed");
  } finally { f.stream.dispose(); }
});

test("a Close without a reason while this page's own link is down ends as unreachable and leaves no stray rejection", async () => {
  const hooks = { diagnoseMs: 30, dropped: false, inventory: () => new Promise<Record<string, unknown>>(() => undefined) };
  const f = await fixture(false, () => undefined, undefined, hooks);
  const stray: unknown[] = [];
  const onStray = (reason: unknown): void => { stray.push(reason); };
  process.on("unhandledRejection", onStray);
  try {
    hooks.dropped = true;
    f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
    await new Promise<void>((resolve) => setTimeout(resolve, 100));
    expect(f.stream.current).toEqual({ kind: "failed", reason: "unreachable" });
    expect(stray).toEqual([]);
  } finally { process.off("unhandledRejection", onStray); f.stream.dispose(); }
});

test("disposing while the inventory is asked ends the question without a state change", async () => {
  const f = await fixture(false, () => undefined, undefined, { diagnoseMs: 5000, inventory: () => new Promise<Record<string, unknown>>(() => undefined) });
  f.handlers.get(1)!.onFrame({ type: "Close", code: 4404, reason: "viewer ended" }, new Uint8Array(), 0);
  const before = f.stream.current;
  f.stream.dispose();
  await new Promise<void>((resolve) => setTimeout(resolve, 20));
  expect(f.stream.current).toEqual(before);
});
