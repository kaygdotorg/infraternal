/**
 * One app-window or screen stream, from the page's side (D200, D208, D232, D254, D266).
 *
 * It starts the stream on the machine (`desktop.session.start`), attaches a viewer on one stream of the page's single
 * WebSocket, hands every encoded access unit to a decode worker that owns the visible canvas, and keeps the honest
 * state of all of that (`status.ts`). It is DOM-free except for the surface it makes (a canvas) and the worker.
 *
 * Costs, because several windows may stream at once:
 * - The main thread only copies each access unit into a transferred buffer; decoding and drawing are in the worker.
 * - A stream that is not visible detaches its viewer and resets its worker: no bytes arrive and nothing decodes. After
 *   a while (at once on a phone) the worker and its surface are released too. The session stays on the machine, so
 *   coming back attaches again and the server sends a keyframe first.
 * - Input is sent only after control was approved, moves are coalesced to one per animation frame by the caller.
 *   Control lost to a dropped connection is asked for again on the next welcome; control the person gave back, or a
 *   window that went out of sight, waits for the person.
 *
 * The machine's own words about what is happening to a stream (the app quit, a permission was withdrawn, local input
 * pauses remote input) reach the page through `desktop.session.clock`, polled only while control is in use; the shape
 * it parses is documented at `parseStatus`. Everything else is derived from what the wire already says: the stream
 * closing, an action refusing, the socket dropping.
 */
import type { MuxConnection, StreamHandler } from "../../connection";
import { MAX_VIDEO_BYTES, endReason, type VideoInput } from "../../../../../packages/protocol/src/desktop";
import type { WireFrame } from "../../../../../packages/protocol/src/codec";
import { parseInventory, type AppTarget } from "./inventory";
import { chooseSize, densityMilli, sizeChanged, type StreamSize } from "./size";
import { onConnection, type ControlState, type StreamState } from "./status";
import { parsePointerShape, type PointerShape } from "./pointer";
import { traceClock, traceEnabled, recordFrame } from "./frame-trace";
import type { FromWorker, ToWorker, WorkerStats } from "./worker-protocol";

/** `no-preference` lets the browser pick hardware decoding where it has it (the choice is the browser's, not ours). */
const HARDWARE: HardwareAcceleration = "no-preference";
/**
 * Maximum transferred units awaiting acknowledgement from this stream's worker (#146). After a main-thread stall the socket's
 * queued messages run before the worker's acknowledgements do: a 40 ms stall at 120 fps hands over 5 units at once, 160 ms
 * about 20. A credit of 4 refused the fifth and forced a keyframe (41–251 KB) where 0.5 KB deltas were waiting. 32 units cover
 * a 250 ms stall at 120 fps; the byte bound below still caps memory. There is deliberately no
 * age bound here: the page's own stall would count against it. The worker bounds the age of what waits for its decoder.
 */
export const MAX_HANDOFF_UNITS = 32;
/** How many times a start waits for a lost connection and goes again. */
const MAX_START_TRIES = 6;
/** A desktop window releases its worker and surface after this long off screen. A phone does it at once (memory). */
const RELEASE_AFTER_MS = 30_000;
/** After control is refused, ask again no sooner than this. */
const CONTROL_RETRY_MS = 15_000;
/** The status poll while control is in use, and how long after the last input it keeps asking (an idle window asks nothing). */
const STATUS_EVERY_MS = 500;
/** How long after the last input the status poll keeps asking (see `STATUS_EVERY_MS`). */
const STATUS_WHILE_MS = 4000;
/**
 * How often a live, visible window asks the machine for its window's shape when nobody is typing (the status poll above
 * reports it too while control is in use). The machine's own window follower runs once a second; this matches it.
 */
const SHAPE_EVERY_MS = 1000;
/**
 * While the person is moving the pointer, the status poll runs this often instead of `STATUS_EVERY_MS`, so a change of
 * the machine's pointer shape (arrow to text bar over a field) reaches the page within about one round trip more.
 */
const POINTER_EVERY_MS = 120;
/** How long after the last pointer event the faster poll (`POINTER_EVERY_MS`) continues. */
const POINTER_WHILE_MS = 600;
/**
 * After the machine comes back online with a session held, the viewer attaches again. A session that survived answers with a
 * keyframe at once; one that did not answers with a Close, or (when the server still holds a session whose source is gone) with
 * nothing. This is how long the page waits for the first picture before it says the session ended. One timer, armed only while
 * recovering, so an idle or healthy stream runs none.
 */
const RECOVER_MS = 6000;
/** How long the machine's inventory may take when a Close gave no reason (`diagnose`) before the window says the machine can't be reached. */
const DIAGNOSE_MS = 8000;
/** A shape change smaller than this (relative) is rounding, not a new shape. */
const SHAPE_EPSILON = 0.005;

/** The callbacks a stream uses to tell its window what happened. They run on the main thread, in the order things occurred. */
export interface StreamEvents {
  state(state: StreamState): void;
  control(control: ControlState): void;
  /** The decoded picture's size, in pixels (for mapping pointer positions and for the letterbox). */
  picture(size: { width: number; height: number }): void;
  /** The surface to show: made when the stream starts and when it comes back after being released; `undefined` when released. */
  surface(canvas: HTMLCanvasElement | undefined): void;
  /** The machine's window (or screen) shape, width / height of what it captures: on the first report and on each change. */
  shape(aspect: number): void;
  /**
   * The machine's pointer shape changed (or `undefined`: use the ordinary pointer). Reported only while this window
   * controls the machine, and on release. Optional so a host that draws no pointer need not implement it.
   */
  cursor?(shape: PointerShape | undefined): void;
}

/** What a stream needs: the connection, which machine and target to stream, and the callbacks. `makeWorker` is a test seam. */
export interface StreamOptions {
  connection: Pick<MuxConnection, "call" | "openStream" | "closeStream" | "send" | "isWelcomed" | "onWelcome">;
  hostId: string;
  target: AppTarget;
  /** True on a touch device: memory is tight, so a hidden stream releases its worker at once. */
  coarse: boolean;
  events: StreamEvents;
  /** Test seam: makes the decode worker. */
  makeWorker?: () => Worker;
  /** Test seam: how long to wait for a first picture after the machine came back (default `RECOVER_MS`). */
  recoverMs?: number;
  /** Test seam: how long a diagnosis may wait for the machine's inventory (default `DIAGNOSE_MS`). */
  diagnoseMs?: number;
}

/** What `desktop.session.clock` says, reduced. All fields are optional; absent means "nothing to report". */
export interface MachineStatus {
  /** The window is gone, or the machine stopped sharing it. */
  gone?: boolean;
  /** The machine withdrew a permission. */
  permission?: "Screen Recording" | "Accessibility";
  /** Remote input waits this long because someone is using the machine. */
  inputPausedMs?: number;
  /**
   * Width / height of what the machine captures (its window with its menus, or the screen), from `capture_rect`, when
   * that shape is the machine's own: a screen, or a window that does not follow the canvas window's size.
   */
  shape?: number;
  /** The pointer image the machine is showing, when it reported a usable one (see `pointer.ts`). */
  cursor?: PointerShape;
}

/**
 * Reads the status the machine reports. Proposed shape (nothing here is guessed to exist in the current reply; an
 * unknown or missing field changes nothing):
 * `{ "state": "capturing" | "gone" | "permission_missing", "permission"?: "screen_recording" | "accessibility",
 *    "input"?: { "pause_remaining_ms": number } }`
 */
export function parseStatus(value: unknown): MachineStatus {
  const v = value && typeof value === "object" ? value as Record<string, unknown> : {};
  const out: MachineStatus = {};
  if (v.state === "gone") out.gone = true;
  if (v.state === "permission_missing") out.permission = v.permission === "accessibility" ? "Accessibility" : "Screen Recording";
  const input = v.input && typeof v.input === "object" ? v.input as Record<string, unknown> : undefined;
  const wait = input?.pause_remaining_ms;
  if (typeof wait === "number" && Number.isFinite(wait) && wait > 0 && wait <= 60_000) out.inputPausedMs = wait;
  const rect = v.capture_rect && typeof v.capture_rect === "object" ? v.capture_rect as Record<string, unknown> : undefined;
  const w = rect?.width, h = rect?.height;
  // A window that follows the canvas window's size (reason "following") takes the canvas shape, so it reports none:
  // shaping the canvas window to it would undo the person's own resize before the machine catches up.
  const follows = v.reason === "following";
  const cursor = parsePointerShape(v.cursor);
  if (cursor) out.cursor = cursor;
  if (!follows && typeof w === "number" && typeof h === "number" && Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0) out.shape = w / h;
  return out;
}

/** A UUID string as its 16 bytes, or `undefined` when it is not a valid UUID. */
const uuidBytes = (id: string): Uint8Array | undefined => {
  const hex = id.replaceAll("-", "");
  return /^[0-9a-f]{32}$/i.test(hex) ? new Uint8Array(hex.match(/../g)!.map((b) => parseInt(b, 16))) : undefined;
};

/** Whether this browser can show a stream at all: it needs WebCodecs and a canvas it can hand to a worker. */
export function streamingSupport(): "ok" | "decoder" | "canvas" {
  if (typeof VideoDecoder === "undefined" || typeof EncodedVideoChunk === "undefined" || typeof Worker === "undefined") return "decoder";
  if (typeof OffscreenCanvas === "undefined" || typeof HTMLCanvasElement === "undefined" || !("transferControlToOffscreen" in HTMLCanvasElement.prototype)) return "canvas";
  return "ok";
}

/**
 * One app-window or screen stream, from the page's side. Call `open` to start, `setVisible` as the window comes and goes from view, `resize`
 * when its body changes size, `takeControl` and `sendInput` for input, and `dispose` when the window closes (which also stops the stream on
 * the machine). Read `current`, `controlState` and `hasSession` for the present state; changes also arrive through `StreamOptions.events`.
 */
export class AppStream {
  private state: StreamState = { kind: "idle" };
  private control: ControlState = { kind: "none" };
  private session: { id: string; bytes: Uint8Array } | undefined;
  private streamId: number | undefined;
  private attached = false;
  private worker: Worker | undefined;
  private canvas: HTMLCanvasElement | undefined;
  private size: StreamSize | undefined;
  private visible = false;
  private started = false;
  private disposed = false;
  private hadPicture = false;
  private generation = 0;
  private releaseTimer = 0;
  /** The one-shot wait for a first picture after the machine came back (`RECOVER_MS`); 0 when not recovering. */
  private recoverTimer = 0;
  /** Ends the inventory question in flight (and its `DIAGNOSE_MS` timer) at once; undefined when none is being asked. */
  private cancelDiagnose: (() => void) | undefined;
  /** The machine's agent went offline while this stream held a session: no picture has arrived since it came back. */
  private recovering = false;
  /** What the host list last said about the machine: is its agent connected. */
  private hostOnline = true;
  private statusTimer = 0;
  private statusBusy = false;
  private controlRefusedAt = -Infinity;
  /**
   * The person holds control and has not given it back. A dropped connection or a retired viewer clears the lease on
   * the server; this remembers the intent so the next welcome asks again by itself (no click needed).
   */
  private keepControl = false;
  /**
   * The server lets only the controller change the machine's window size, so a canvas resize has to hold the lease.
   * That is bookkeeping, not the person taking over: `leased` says the lease is held for the size alone. It is never
   * announced (`control` stays "none", so no badge and no "controlled" word), it never sends input, and it ends with
   * every event that ends control (`setControl("none")` clears it).
   */
  private leased = false;
  /** A quiet lease request is on its way: a drag-resize asks once, and the answer pushes the latest size. */
  private leasing = false;
  /** Counts releases: a size-only lease that was asked for before a release and lands after it is withdrawn at once. */
  private releaseEpoch = 0;
  /** The size the machine was last told (Start's, or the last Size message): what a hand resize is compared against. */
  private pushedSize: StreamSize | undefined;
  /** When a size-only lease was last refused; throttles only size-only attempts, never the person's own control. */
  private leaseRefusedAt = -Infinity;
  /** Credits remain charged until the worker handles each transferred buffer, even across reconnects. */
  private handoffUnits = 0;
  private handoffBytes = 0;
  /** Indicates a dropped reference. Only a keyframe can resume delivery. */
  private waitingForHandoffKeyframe = false;
  private lastHandoffSequence = 0n;
  private shapeTimer = 0;
  private shapeBusy = false;
  private lastShape: number | undefined;
  private lastInputAt = -Infinity;
  /** When the last pointer event (move, button, wheel) was sent; drives the faster status poll. */
  private lastPointerAt = -Infinity;
  /** The id of the machine pointer shape last handed to the window, so an unchanged shape is not repainted. */
  private lastCursorId: string | undefined;
  private pausedTimer = 0;
  private statsWaiters: Array<(stats: WorkerStats) => void> = [];
  /** Native sessions to release on Retry/disposal, including retired viewers and disconnected Stops. */
  private pendingStops: Set<string> | undefined;
  private stopTask: Promise<boolean> | undefined;
  private stopWelcomeOff: (() => void) | undefined;

  constructor(private readonly o: StreamOptions) {}

  /** The stream's present state. */
  get current(): StreamState { return this.state; }
  /** The present control state. */
  get controlState(): ControlState { return this.control; }
  /** True once the machine has started a session for this stream and it has not been stopped. */
  get hasSession(): boolean { return this.session !== undefined; }

  /** Publishes a new state (nothing when it is the same). A card that has ended also drops the question about why it did not start. */
  private setState(next: StreamState): void {
    if (this.state.kind === next.kind && JSON.stringify(this.state) === JSON.stringify(next)) return;
    this.state = next;
    // A card that has ended needs no answer to a question about why it did not start.
    if (next.kind === "closed") this.cancelDiagnose?.();
    this.o.events.state(next);
  }
  private setControl(next: ControlState): void {
    // Every route that ends control (dropped link, retired viewer, release) also ends a size-only lease.
    if (next.kind === "none") this.leased = false;
    if (this.control.kind === next.kind && JSON.stringify(this.control) === JSON.stringify(next)) return;
    this.control = next;
    this.o.events.control(next);
  }

  /** Starts the stream at `css` size. Safe to call again after a final state (Try again). */
  async open(css: { width: number; height: number; density: number }): Promise<void> {
    const generation = ++this.generation;
    this.started = true;
    this.hadPicture = false;
    this.size = chooseSize(css.width, css.height, css.density);
    this.pushedSize = this.size;
    const support = streamingSupport();
    if (support !== "ok") { this.setState({ kind: "unsupported", reason: support }); return; }
    this.setState({ kind: "connecting" });
    // A call made while the socket is down would wait for ever (nothing is sent), and one in flight when the socket drops is
    // rejected: either way the start waits for the connection and goes again, a few times, before it explains itself.
    let attempts = 0;
    while (attempts < MAX_START_TRIES) {
      await this.welcomed();
      if (generation !== this.generation || this.disposed) return;
      // A disconnected retry retains the old session ID until Stop is acknowledged (or refused). Starting first
      // would leave both native captures alive when the socket comes back.
      if (this.pendingStops?.size) {
        if (!(await this.flushStops())) continue;
        if (!this.o.connection.isWelcomed) continue;
      }
      if (await this.start(generation, attempts === MAX_START_TRIES - 1)) return;
      attempts++;
    }
  }

  /** Resolves once the connection is welcomed (now, when it already is). */
  private welcomed(): Promise<void> {
    return new Promise((resolve) => {
      if (this.o.connection.isWelcomed) { resolve(); return; }
      const off = this.o.connection.onWelcome(() => { off(); resolve(); });
    });
  }

  /** One try at starting the session. True when it is settled (started, or explained); false when the connection was lost and another try is due. */
  private async start(generation: number, last: boolean): Promise<boolean> {
    try {
      if (!this.size) return true;
      // What the machine is told here is what a later hand resize is compared with, even when the box moved (and was only
      // looked at) while this start waited for the connection.
      this.pushedSize = this.size;
      const start = {
        host_id: this.o.hostId,
        start: {
          target: this.o.target.type === "window"
            ? { type: "window", window_id: this.o.target.windowId, owner_pid: this.o.target.ownerPid }
            : { type: "screen", display_id: this.o.target.displayId },
          size: { width: this.size.width, height: this.size.height, canvas_width: this.size.canvasWidth, canvas_height: this.size.canvasHeight, backing_scale: this.size.backingScale },
        },
        delivery: "reliable",
      };
      const reply = await this.o.connection.call("desktop.session.start", start);
      if (generation !== this.generation || this.disposed) { void this.stopSession(typeof reply.session_id === "string" ? reply.session_id : undefined); return true; }
      const id = typeof reply.session_id === "string" ? reply.session_id : "";
      const bytes = uuidBytes(id);
      if (!bytes) { this.setState({ kind: "failed", reason: "refused" }); return true; }
      this.session = { id, bytes };
      // Not on screen yet: the session waits on the machine and the viewer attaches when the window is shown.
      if (this.visible) this.attach();
      return true;
    } catch (error) {
      if (generation !== this.generation || this.disposed) return true;
      if (error instanceof Error && error.message === "connection lost" && !last) return false;
      await this.diagnose(generation, error);
      return true;
    }
  }

  /**
   * A refused or failed start is explained from the machine's own inventory, the one honest source: no longer listed
   * means the window is gone; a permission it reports as missing is named; a connection that dropped is retried by the
   * reconnect; anything else is a plain refusal.
   */
  private async diagnose(generation: number, error: unknown): Promise<void> {
    if (error instanceof Error && error.message === "connection lost") { this.setState({ kind: "failed", reason: "unreachable" }); return; }
    try {
      // The inventory goes through the machine itself. One that is restarting may never answer, and the window would keep saying
      // "live" for as long as it is asked, so the wait is bounded and a silent machine counts as unreachable.
      // The wait for the connection to be welcomed is inside the bound too: a page whose own link dropped (a phone in the
      // background) is just as silent, and the rejection is handled from the moment the timer starts.
      let timer = 0;
      let reply: unknown;
      try {
        const silent = new Promise<never>((_, reject) => {
          timer = window.setTimeout(() => reject(new Error("silent")), this.o.diagnoseMs ?? DIAGNOSE_MS);
          this.cancelDiagnose = () => reject(new Error("cancelled"));
        });
        reply = await Promise.race([this.welcomed().then(() => this.o.connection.call("desktop.windows", { host_id: this.o.hostId })), silent]);
      } finally { window.clearTimeout(timer); this.cancelDiagnose = undefined; }
      const inventory = parseInventory(reply);
      if (generation !== this.generation || this.disposed) return;
      const t = this.o.target;
      if (inventory.permissions.screenRecording === false) { this.setState({ kind: "permission", what: "Screen Recording" }); return; }
      const listed = t.type === "screen" ? inventory.screens.some((s) => s.target.displayId === t.displayId) : inventory.windows.some((w) => w.target.windowId === t.windowId && w.target.ownerPid === t.ownerPid);
      // Still listed after the server ended a viewer that was running: the machine came back and this session is the one it
      // lost (a quick restart), so the way on is Reconnect, not a start that "did not work".
      const ended = error instanceof Error && error.message === "closed";
      this.setState(listed ? (ended ? { kind: "closed", why: "session-lost" } : { kind: "failed", reason: "refused" }) : { kind: "closed" });
    } catch (cause) {
      if (cause instanceof Error && cause.message === "cancelled") return;
      if (generation === this.generation && !this.disposed) this.setState({ kind: "failed", reason: "unreachable" });
    }
  }

  // ---- the viewer on the socket -----------------------------------------------------------------------------------

  /** Attaches the viewer and renews its control lease after a dropped connection. */
  private attach(): void {
    if (this.streamId !== undefined || !this.session || this.disposed) return;
    this.ensureSurface();
    this.resetWorker();
    const handler: StreamHandler = {
      onSocketOpen: () => undefined,
      onWelcome: () => {
        if (!this.session || this.streamId === undefined) return;
        this.attached = true;
        this.o.connection.send(this.streamId, { type: "Desktop", message: { kind: "attach", sessionId: this.session.bytes, delivery: 0 } });
        // Attached again: a window that was live shows "reconnecting" until its first new picture; a paused one stays paused
        // until then; a window that never had a picture is still connecting.
        if (this.state.kind === "live" && this.hadPicture) this.setState({ kind: "reconnecting" });
        if (this.keepControl) void this.takeControl(false);
        if (this.recovering && this.hostOnline) this.armRecover();
      },
      onFrame: (frame) => this.frame(frame),
      onDisconnected: () => {
        this.attached = false;
        this.setControl({ kind: "none" });
        this.setState(onConnection(this.state, false, this.hadPicture));
        this.resetWorker();
      },
      hasSession: () => false,
      onStatus: () => undefined,
    };
    this.streamId = this.o.connection.openStream(handler);
  }

  /** Retires the current attachment and resets the decoder while retaining its surface. */
  private detach(): void {
    if (this.streamId === undefined) return;
    const id = this.streamId;
    this.streamId = undefined;
    this.attached = false;
    this.o.connection.closeStream(id);
    this.resetWorker();
    window.clearTimeout(this.statusTimer);
    this.statusTimer = 0;
    window.clearTimeout(this.pausedTimer);
    window.clearTimeout(this.shapeTimer);
    this.shapeTimer = 0;
  }

  /** Handles viewer retirement and admits encoded video within the worker handoff budget. */
  private frame(frame: WireFrame): void {
    if (frame.type === "Close") {
      // Close retires this viewer; the server may still retain native capture.
      // Keep its identity for Retry/disposal without stopping sibling viewers
      // merely because this attachment ended. The local handler retires now.
      window.clearTimeout(this.recoverTimer);
      this.recoverTimer = 0;
      this.recovering = false;
      const retired = this.session?.id;
      this.detach();
      if (retired) (this.pendingStops ??= new Set()).add(retired);
      this.session = undefined;
      this.setControl({ kind: "none" });
      const ended = endReason(frame.code);
      if (ended) {
        this.keepControl = false;
        this.releaseSurface();
        this.setState(ended === "window-closed" ? { kind: "closed" } : { kind: "closed", why: ended });
      } else {
        // The server ended this viewer without saying why (most often it lost the machine). The picture is stale from now on, so
        // a live window stops saying "live" at once; the diagnosis only chooses the words that replace it.
        if (this.state.kind === "live") this.setState({ kind: "reconnecting" });
        void this.diagnose(this.generation, new Error("closed"));
      }
      return;
    }
    if (frame.type !== "Desktop" || frame.message.kind !== "video") return;
    const worker = this.worker;
    if (!worker || !this.attached) return;
    const m = frame.message;
    if (this.handoffUnits >= MAX_HANDOFF_UNITS || this.handoffBytes + m.bytes.byteLength > MAX_VIDEO_BYTES) {
      this.waitingForHandoffKeyframe = true;
      return;
    }
    if (this.waitingForHandoffKeyframe && !m.keyframe) return;
    this.waitingForHandoffKeyframe = false;
    this.lastHandoffSequence = m.sequence;
    this.handoffUnits++;
    this.handoffBytes += m.bytes.byteLength;
    const receivedAt = this.measuring ? traceClock() : 0;
    // The access unit is a view into the socket's receive buffer, which the next message reuses: copy it into a buffer
    // the worker takes over (one memcpy of the unit, nothing else on this thread).
    const copy = m.bytes.slice();
    const packet: ToWorker = { t: "chunk", sequence: Number(m.sequence), keyframe: m.keyframe, bytes: copy.buffer };
    if (this.measuring) packet.trace = { captureNs: m.captureNs.toString(), bytes: copy.byteLength, receivedAt, copyFinishedAt: traceClock() };
    worker.postMessage(packet, [copy.buffer]);
  }

  // ---- the worker and its surface ---------------------------------------------------------------------------------

  private readonly measuring = traceEnabled();

  /** Creates the canvas and its worker once, until the surface is released. */
  private ensureSurface(): void {
    window.clearTimeout(this.releaseTimer);
    if (this.worker) return;
    const canvas = document.createElement("canvas");
    canvas.className = "aw-surface";
    canvas.width = 2; canvas.height = 2;
    const offscreen = canvas.transferControlToOffscreen();
    const worker = this.o.makeWorker ? this.o.makeWorker() : new Worker(new URL("./decode.worker.on-demand.js", document.baseURI), { type: "module" });
    worker.onmessage = (event: MessageEvent<FromWorker>) => {
      if (this.worker === worker) this.fromWorker(event.data);
    };
    worker.onerror = () => { this.setState({ kind: "failed", reason: "decode" }); };
    worker.postMessage({ t: "init", canvas: offscreen, hardware: HARDWARE, ...(this.measuring ? { measure: true } : {}) } satisfies ToWorker, [offscreen]);
    this.worker = worker;
    this.canvas = canvas;
    this.o.events.surface(canvas);
  }

  /** Retires the worker and frees its surface and outstanding video credits. */
  private releaseSurface(): void {
    if (!this.worker) return;
    this.worker.postMessage({ t: "close" } satisfies ToWorker);
    this.worker.terminate();
    this.worker = undefined;
    this.handoffUnits = this.handoffBytes = 0;
    this.canvas = undefined;
    this.hadPicture = false;
    this.o.events.surface(undefined);
  }

  /** Reset decoder state without refunding credits still in the worker's message queue. */
  private resetWorker(): void {
    this.waitingForHandoffKeyframe = false;
    this.lastHandoffSequence = 0n;
    this.worker?.postMessage({ t: "reset" } satisfies ToWorker);
  }

  /** Route worker results, including credit returned after processing an access unit. */
  private fromWorker(m: FromWorker): void {
    switch (m.t) {
      case "admitted":
        this.handoffUnits--;
        this.handoffBytes -= m.bytes;
        if (this.handoffUnits === 0 && this.waitingForHandoffKeyframe && this.streamId !== undefined && this.attached) {
          this.o.connection.send(this.streamId, { type: "Desktop", message: { kind: "repair", lastSequence: this.lastHandoffSequence } });
        }
        return;
      case "first":
        window.clearTimeout(this.recoverTimer);
        this.recoverTimer = 0;
        this.recovering = false;
        this.hadPicture = true;
        this.o.events.picture({ width: m.width, height: m.height });
        if (this.visible) this.setState({ kind: "live" });
        this.pollShape();
        return;
      case "size": this.o.events.picture({ width: m.width, height: m.height }); return;
      case "repair":
        if (this.streamId !== undefined && this.attached) this.o.connection.send(this.streamId, { type: "Desktop", message: { kind: "repair", lastSequence: BigInt(m.lastSequence) } });
        return;
      case "error":
        if (m.reason === "decode") this.setState(this.hadPicture ? this.state : { kind: "failed", reason: "decode" });
        else this.setState({ kind: "unsupported", reason: m.reason === "unsupported-canvas" ? "canvas" : "codec" });
        return;
      case "trace": recordFrame(m.frame); return;
      case "stats": for (const w of this.statsWaiters.splice(0)) w(m.stats); return;
    }
  }

  /** The worker's counters (measurement). */
  stats(): Promise<WorkerStats | undefined> {
    if (!this.worker) return Promise.resolve(undefined);
    return new Promise((resolve) => { this.statsWaiters.push(resolve); this.worker?.postMessage({ t: "stats" } satisfies ToWorker); });
  }

  // ---- the machine coming and going -------------------------------------------------------------------------------

  /**
   * Tells the stream whether the machine's infraternal agent is connected, as the server's host list says (pushed to the page,
   * never polled).
   *
   * A restarted agent loses every capture session, but the server keeps retrying the old one and may send this viewer no Close.
   * When the host list shows the agent go offline the stream is `recovering` until its first new picture or a Close: the viewer
   * attaches again once the agent is back (a surviving session answers with a keyframe at once) and `RECOVER_MS` after that
   * attach with no picture the session is declared lost and the window offers Reconnect. `recovering` outlives hiding: a hidden
   * window asks for nothing, and the wait starts when it attaches. Known gap: a restart faster than the host list's offline
   * snapshot never shows offline, and the list carries no connection stamp to tell it apart (needs the server).
   */
  hostChanged(host: { online: boolean }): void {
    if (this.disposed || !this.started || !this.session) return;
    this.hostOnline = host.online;
    if (!host.online) {
      this.recovering = true;
      window.clearTimeout(this.recoverTimer);
      this.recoverTimer = 0;
      if (this.state.kind === "live" && this.hadPicture) this.setState({ kind: "reconnecting" });
      return;
    }
    if (!this.recovering) return;
    // A hidden window attaches when it is shown again (`setVisible`), and `attach` starts the wait.
    if (!this.visible) return;
    this.detach();
    this.attach();
  }

  /** Starts the single wait for a first picture; a picture, a Close, hiding or disposal cancels it. */
  private armRecover(): void {
    window.clearTimeout(this.recoverTimer);
    this.recoverTimer = window.setTimeout(() => {
      this.recoverTimer = 0;
      if (this.disposed || !this.session || !this.recovering || !this.hostOnline) return;
      this.endSession("session-lost");
    }, this.o.recoverMs ?? RECOVER_MS);
  }

  /** Drops the session the machine can no longer serve and says so; the session id is stopped on Retry or disposal, like any retired viewer. */
  private endSession(why: "session-lost"): void {
    const retired = this.session?.id;
    this.detach();
    if (retired) (this.pendingStops ??= new Set()).add(retired);
    this.session = undefined;
    this.recovering = false;
    this.keepControl = false;
    this.setControl({ kind: "none" });
    this.releaseSurface();
    this.setState({ kind: "closed", why });
  }

  // ---- visibility, size, input --------------------------------------------------------------------------------------

  /** The window is on screen and live (true), or off screen, in another view or the page is hidden (false). */
  setVisible(visible: boolean): void {
    if (visible === this.visible) return;
    this.visible = visible;
    if (this.disposed || !this.started) return;
    if (!visible) {
      // Only a window with a picture to remember is "paused"; one still connecting stays connecting.
      if (this.hadPicture && (this.state.kind === "live" || this.state.kind === "reconnecting")) this.setState({ kind: "paused" });
      // Out of sight is not a transient loss: control comes back only from the person.
      this.keepControl = false;
      this.setControl({ kind: "none" });
      this.detach();
      window.clearTimeout(this.recoverTimer);
      this.recoverTimer = 0;
      window.clearTimeout(this.releaseTimer);
      if (this.o.coarse) this.releaseSurface();
      else this.releaseTimer = window.setTimeout(() => this.releaseSurface(), RELEASE_AFTER_MS);
      return;
    }
    window.clearTimeout(this.releaseTimer);
    if (this.session && this.streamId === undefined && (this.state.kind === "paused" || this.state.kind === "connecting" || this.state.kind === "reconnecting")) {
      this.attach();
    }
  }

  /**
   * The window body's layout size changed. The latest size is always remembered; whether the machine's window follows it
   * (D208 A2) depends on who changed it:
   * - `byHand` false is the card following what it was shown (the machine's own shape, a layout settling): looking,
   *   which never takes a lease, never shows control and sends nothing (D208 A3).
   * - `byHand` true is a person's resize or move settling: the machine's window follows, quietly, under a size-only
   *   lease (`leased`) that nothing on the page announces. It is compared with the size the machine was last told, not
   *   with the last size seen, so the sizes a drag passed through while looking do not hide the final one.
   */
  resize(css: { width: number; height: number; density: number }, byHand = true): void {
    const next = chooseSize(css.width, css.height, css.density);
    this.size = next;
    if (!byHand || !sizeChanged(this.pushedSize, next)) return;
    if (this.canPushSize()) this.pushSize();
    else void this.leaseForSize();
  }

  /** Whether a lease is held, for input (announced) or for the size alone (quiet). */
  private canPushSize(): boolean { return this.leased || this.control.kind === "controlled" || this.control.kind === "paused"; }

  /**
   * Holds the controller lease for the size alone, and pushes the latest size once it is held. Silent by design: a
   * refusal is not "view only" (nobody tried to control), it just leaves the machine's window as it is. Asked again no
   * sooner than `CONTROL_RETRY_MS` after a refusal, like real control.
   */
  private async leaseForSize(): Promise<void> {
    if (this.leasing || this.leased || this.streamId === undefined || !this.attached || !this.o.connection.isWelcomed) return;
    if (this.control.kind === "requesting" || performance.now() - this.leaseRefusedAt < CONTROL_RETRY_MS) return;
    const id = this.streamId;
    const epoch = this.releaseEpoch;
    this.leasing = true;
    try {
      await this.o.connection.call("desktop.session.control", { stream_id: id });
      if (this.streamId !== id || this.disposed) return;
      // The window was let go of while the call was in flight: the server now holds a lease nobody wants. Withdraw it the
      // only way the server offers (retire this viewer, see `releaseControl`) instead of keeping it on a window that is no
      // longer the active one.
      if (epoch !== this.releaseEpoch) { this.retireViewer(); return; }
      this.leased = true;
      this.pushSize();
    } catch {
      // Its own clock: a refusal here (the viewer may not be registered yet) must never delay the person's real control.
      if (this.streamId === id) this.leaseRefusedAt = performance.now();
    } finally { this.leasing = false; }
  }

  private pushSize(): void {
    if (!this.size || this.streamId === undefined || !this.attached || !this.canPushSize()) return;
    this.pushedSize = this.size;
    this.o.connection.send(this.streamId, { type: "Desktop", message: { kind: "size", width: this.size.width, height: this.size.height, densityMilli: densityMilli(this.size) } });
  }

  /** Sends one input event. The caller has checked that this window may control; this checks that control is held. */
  sendInput(input: VideoInput): boolean {
    if (this.streamId === undefined || !this.attached || this.control.kind !== "controlled") return false;
    this.o.connection.send(this.streamId, { type: "Desktop", message: { kind: "input", input } });
    this.lastInputAt = performance.now();
    if (input.kind === "mouse" || input.kind === "scroll") this.lastPointerAt = this.lastInputAt;
    // The machine's words about this stream are asked only while the person is using it.
    if (!this.statusTimer) this.pollStatus();
    return true;
  }

  /**
   * Asks to control the machine through this stream. An explicit handover sends the current size before input.
   * Reconnect renews the lease with the native geometry that already exists.
   */
  async takeControl(syncSize = true): Promise<boolean> {
    if (this.control.kind === "controlled") return true;
    if (this.control.kind === "requesting" || this.streamId === undefined || !this.attached || !this.o.connection.isWelcomed) return false;
    if (performance.now() - this.controlRefusedAt < CONTROL_RETRY_MS) return false;
    const id = this.streamId;
    this.setControl({ kind: "requesting" });
    try {
      await this.o.connection.call("desktop.session.control", { stream_id: id });
      if (this.streamId !== id) return false;
      this.keepControl = true;
      this.setControl({ kind: "controlled" });
      if (syncSize) this.pushSize();
      this.pollStatus();
      return true;
    } catch {
      if (this.streamId === id) {
        this.controlRefusedAt = performance.now();
        this.keepControl = false;
        this.setControl({ kind: "view-only", why: "rights" });
      }
      return false;
    }
  }

  /** The window lost focus: held keys and buttons are released on the machine, and the indicator goes quiet. */
  releaseControl(): void {
    const held = this.leased || this.control.kind === "controlled" || this.control.kind === "paused" || this.control.kind === "requesting";
    this.keepControl = false;
    this.releaseEpoch++;
    this.setControl({ kind: "none" });
    this.noteCursor(undefined, true);
    window.clearTimeout(this.statusTimer);
    window.clearTimeout(this.pausedTimer);
    this.statusTimer = 0;
    if (held) this.retireViewer();
  }

  /**
   * Withdraws the controller lease. Input::Release clears held keys but intentionally retains the native lease, and the
   * server has no message that gives only the lease back, so this viewer is retired and the existing session is viewed
   * again under a new stream id (so a late acquisition cannot regain control). It costs one new keyframe, which is why it
   * runs only when a lease, for input or for a size alone, was really held: a size-only lease needs it too, because
   * leaving it would keep the machine's own control indicator up on a window the person has left.
   */
  private retireViewer(): void {
    this.detach();
    if (this.visible && this.session && !this.disposed) this.attach();
  }

  /**
   * The machine refused input because macOS has not allowed Accessibility. Control is given back like a release and
   * the window turns view-only with the permission sentence; the picture is untouched. Retrying is throttled like any
   * refused control, so a person who has just allowed it is asked again on their next click after `CONTROL_RETRY_MS`.
   */
  private refuseForAccessibility(): void {
    this.releaseControl();
    this.controlRefusedAt = performance.now();
    this.setControl({ kind: "view-only", why: "accessibility" });
  }

  /** Whether the person may try to control again (the view-only state shows until the retry window passes). */
  clearViewOnly(): void { if (this.control.kind === "view-only") this.setControl({ kind: "none" }); }

  /** Hands a new machine pointer shape to the window once per change; `undefined` resets to the ordinary pointer. */
  private noteCursor(shape: PointerShape | undefined, reset = false): void {
    if (this.disposed) return;
    if (!shape && !reset) return;
    if (shape?.id === this.lastCursorId) return;
    this.lastCursorId = shape?.id;
    this.o.events.cursor?.(shape);
  }

  private noteShape(shape: number | undefined): void {
    if (shape === undefined || this.disposed) return;
    if (this.lastShape !== undefined && Math.abs(shape / this.lastShape - 1) < SHAPE_EPSILON) return;
    this.lastShape = shape;
    this.o.events.shape(shape);
  }

  /**
   * Follows the machine's window shape while the picture is live and on screen, so the canvas window can take that shape
   * (TASTE "A remote window takes its own shape"). One small call a second per visible window; none while hidden.
   */
  private pollShape(): void {
    window.clearTimeout(this.shapeTimer);
    this.shapeTimer = 0;
    const session = this.session;
    if (!session || !this.visible || !this.attached || this.disposed || this.shapeBusy) return;
    const streamId = this.streamId;
    const current = (): boolean => !this.disposed && this.session === session && this.streamId === streamId && this.visible;
    const again = (): void => { if (current()) this.shapeTimer = window.setTimeout(() => this.pollShape(), SHAPE_EVERY_MS); };
    // While the person is typing, the status poll already asks twice a second and reports the shape.
    if (this.statusTimer) { again(); return; }
    this.shapeBusy = true;
    this.o.connection.call("desktop.session.clock", { session_id: session.id }).then((reply) => {
      this.shapeBusy = false;
      if (!current()) return;
      this.noteShape(parseStatus(reply).shape);
      again();
    }, () => { this.shapeBusy = false; again(); });
  }

  /**
   * Asks the machine for its status while this window is in use: input pause, a closed window or withdrawn permission, the
   * window's shape and the pointer shape. Runs every `STATUS_EVERY_MS`, every `POINTER_EVERY_MS` while the pointer moves,
   * and stops `STATUS_WHILE_MS` after the last input or when control is given back.
   */
  private pollStatus(): void {
    window.clearTimeout(this.statusTimer);
    this.statusTimer = 0;
    if (this.control.kind !== "controlled" && this.control.kind !== "paused") return;
    if (performance.now() - this.lastInputAt > STATUS_WHILE_MS) return;
    const session = this.session;
    if (!session || !this.visible || this.statusBusy) return;
    this.statusBusy = true;
    const streamId = this.streamId;
    const current = (): boolean => !this.disposed && this.session === session && this.streamId === streamId && (this.control.kind === "controlled" || this.control.kind === "paused");
    this.o.connection.call("desktop.session.clock", { session_id: session.id }).then((reply) => {
      this.statusBusy = false;
      if (!current()) return;
      const status = parseStatus(reply);
      this.noteShape(status.shape);
      this.noteCursor(status.cursor);
      if (status.gone) { this.setState({ kind: "closed" }); return; }
      // Missing Accessibility only stops input: the helper keeps capturing, so the window stays live and view-only and
      // says where to allow it. The lease is given back so the machine does not show a control indicator nobody holds.
      // A later click asks again (after CONTROL_RETRY_MS), which succeeds once the person has allowed it (#615).
      if (status.permission === "Accessibility") { this.refuseForAccessibility(); return; }
      if (status.permission) { this.setState({ kind: "permission", what: status.permission }); return; }
      window.clearTimeout(this.pausedTimer);
      if (status.inputPausedMs) {
        this.setControl({ kind: "paused", untilMs: performance.now() + status.inputPausedMs });
        // The 2 s of D208 A3: the indication clears by itself when the pause ends.
        this.pausedTimer = window.setTimeout(() => { if (this.control.kind === "paused") this.setControl({ kind: "controlled" }); }, status.inputPausedMs);
      } else if (this.control.kind === "paused") this.setControl({ kind: "controlled" });
      const moving = performance.now() - this.lastPointerAt < POINTER_WHILE_MS;
      this.statusTimer = window.setTimeout(() => this.pollStatus(), moving ? POINTER_EVERY_MS : STATUS_EVERY_MS);
    }, () => { this.statusBusy = false; if (current()) this.statusTimer = window.setTimeout(() => this.pollStatus(), STATUS_EVERY_MS * 4); });
  }

  /** Try again after a failure or a missing permission. */
  retry(css: { width: number; height: number; density: number }): void {
    const previousSession = this.session?.id;
    this.cancelDiagnose?.();
    // Invalidate an in-flight Start before it can publish a session over this retry. Viewer Close only detaches;
    // the server retains its capture, so request Stop while the old session identity is still available.
    this.generation++;
    this.detach();
    this.session = undefined;
    void this.stopSession(previousSession);
    void this.open(css);
  }

  private stopSession(id: string | undefined): void {
    if (id) (this.pendingStops ??= new Set()).add(id);
    if (!this.pendingStops?.size) return;
    if (!this.stopWelcomeOff) this.stopWelcomeOff = this.o.connection.onWelcome(() => { void this.flushStops(); });
    void this.flushStops();
  }

  /** Drain native Stop requests serially and retain them across a lost socket. */
  private flushStops(): Promise<boolean> {
    if (this.stopTask) return this.stopTask;
    const pendingStops = this.pendingStops;
    if (!pendingStops || pendingStops.size === 0) {
      this.stopWelcomeOff?.();
      this.stopWelcomeOff = undefined;
      return Promise.resolve(true);
    }
    if (!this.o.connection.isWelcomed) return Promise.resolve(false);

    const task = (async (): Promise<boolean> => {
      while (pendingStops.size > 0 && this.o.connection.isWelcomed) {
        const id = pendingStops.values().next().value as string;
        try {
          await this.o.connection.call("desktop.session.stop", { session_id: id });
          pendingStops.delete(id);
        } catch (error) {
          if (error instanceof Error && error.message === "connection lost") return false;
          // A refusal or unreadable result is a completed response; retry only when the transport itself was lost.
          pendingStops.delete(id);
        }
      }
      return pendingStops.size === 0;
    })();
    this.stopTask = task;
    void task.then(() => {
      if (this.stopTask !== task) return;
      this.stopTask = undefined;
      if (pendingStops.size === 0) {
        if (this.pendingStops === pendingStops) this.pendingStops = undefined;
        this.stopWelcomeOff?.();
        this.stopWelcomeOff = undefined;
      } else if (this.o.connection.isWelcomed) {
        // A reconnect may welcome while the previous socket's rejected call is settling, or another Stop may arrive as the queue drains.
        queueMicrotask(() => { void this.flushStops(); });
      }
    }, () => {
      if (this.stopTask === task) this.stopTask = undefined;
    });
    return task;
  }

  /** The window closed: the viewer detaches, the worker ends and the machine stops the stream (its window goes back to its own size). */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.generation++;
    this.cancelDiagnose?.();
    window.clearTimeout(this.releaseTimer);
    window.clearTimeout(this.recoverTimer);
    window.clearTimeout(this.statusTimer);
    window.clearTimeout(this.pausedTimer);
    this.detach();
    this.releaseSurface();
    const id = this.session?.id;
    this.session = undefined;
    void this.stopSession(id);
  }
}
