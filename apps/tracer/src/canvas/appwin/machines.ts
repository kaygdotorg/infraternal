/**
 * The machines that can stream and what each one has open right now (D208 A1).
 *
 * A machine is a host the person can reach whose system is a Mac running the infraternal agent (macOS first, A6). Its
 * inventory is asked with `desktop.windows` and kept here with the time it was asked, so the picker, the palette and
 * the window states all read one copy. Nothing is asked unless someone is looking:
 * - the picker and the Screen sharing page poll while they are on screen (the wire has no push for the list yet, so the list is live
 *   to within a poll); a machine that keeps failing is asked less and less often (`retryAfter`), at once when it comes back online, and
 *   again as soon as the page is visible. Nobody ever has to press a button to see the current list (TASTE, owner 2026-12-09:
 *   "refresh is anti-UX");
 * - the palette asks again when it opens and the copy is stale;
 * - a stream that failed asks once, to explain itself.
 * Rows name app icons by hash; `icons` fetches each one once and fires `onChange` when it arrives, so an open picker swaps the
 * letter tile for the real icon. A poll that changes nothing notifies nobody, so an open picker repaints only when the visible
 * inventory (or an icon) changed.
 */
import type { HostEntry } from "../sessions/adapter";
import type { StreamConnection } from "./adapter";
import { AppIcons } from "./app-icons";
import { parseInventory, sameInventory, type Inventory } from "./inventory";

/** What is known about one machine: its last good inventory (kept through a failed poll), the status of the latest ask, and when it was answered. */
export interface MachineState {
  machine: HostEntry;
  /** The last good answer. Kept through a failed poll, so the list does not vanish when the machine blinks. */
  inventory?: Inventory;
  status: "loading" | "ready" | "error";
  /** `performance.now()` of the last answer. */
  at: number;
  /** How many asks in a row have failed; zero after an answer. It sets the wait before the next ask (`retryAfter`). */
  failures: number;
}

/** The major version of macOS in a machine's facts, or `undefined` for another system or shape. */
export function macosMajorOf(facts: Record<string, unknown>): number | undefined {
  if (facts.os !== "macOS" || typeof facts.version !== "string") return undefined;
  const major = /^(\d{1,3})(?:\.|$)/.exec(facts.version)?.[1];
  return major === undefined ? undefined : Number(major);
}

/** A machine that could not say its version is asked again no sooner than this. */
const VERSION_RETRY_MS = 30_000;
/** A copy older than this is asked for again when someone looks. */
export const STALE_MS = 3000;
/** The picker's poll. */
export const POLL_MS = 2000;
/** An ask that gets no answer in this long is an error, so the next one can go. */
const ASK_TIMEOUT_MS = 8000;
/** The longest wait between two asks of a machine that keeps failing. */
export const RETRY_MAX_MS = 30_000;

/**
 * How long to wait before asking a machine again after `failures` failed asks in a row: nothing after an answer, then one poll,
 * doubling with each failure up to `RETRY_MAX_MS` (2, 4, 8, 16, 30 s). A Mac that is asleep is not asked every two seconds, and one
 * that wakes is seen within half a minute, or at once when the host list says it came back online.
 */
export function retryAfter(failures: number): number {
  return failures <= 0 ? 0 : Math.min(RETRY_MAX_MS, POLL_MS * 2 ** (failures - 1));
}

/** Whether a host can stream: a Mac the person reaches through an agent (the embedded host is the server itself). */
export const canStream = (host: HostEntry): boolean => host.id !== "embedded" && host.os === "apple" && host.online !== false;

/**
 * Tells `changed` when machine `hostId` goes offline or comes back, as the server's host list reports it (pushed on the page's
 * own connection: no request, no timer). Fires only when the answer differs from the last one seen, and not while the host list
 * does not carry the machine. Returns the stop function.
 */
export function hostPresence(sessions: { hosts(): HostEntry[]; onChange(listener: () => void): () => void }, hostId: string, changed: (host: { online: boolean }) => void): () => void {
  const read = (): boolean | undefined => sessions.hosts().find((h) => h.id === hostId)?.online;
  let last = read();
  return sessions.onChange(() => {
    const now = read();
    if (now === undefined || now === last) return;
    last = now;
    changed({ online: now });
  });
}

/**
 * The cache of every streamable machine's window list. `refresh` asks one machine (concurrent asks share one call); `refreshAll(maxAge)` asks
 * those whose copy is older than `maxAge`; `poll()` keeps asking every `POLL_MS` while something is looking and returns the stop function.
 * `onChange` fires only when the visible answer changed, not on every poll. A machine that does not answer within 8 seconds is marked
 * `error`, and its last good inventory is kept. Call `dispose` to stop polling and forget everything.
 */
export class Machines {
  /** Releases outstanding welcome callbacks and timeouts when this inventory goes away. */
  private readonly lifetime = new AbortController();
  private readonly states = new Map<string, MachineState>();
  private readonly listeners = new Set<() => void>();
  private readonly inflight = new Map<string, Promise<void>>();
  private timer = 0;
  private pollers = 0;
  /** The streamable machines at the last `refreshAll`: one missing there has just appeared or come back online, and is asked at once. */
  private present = new Set<string>();
  /** Asks again as soon as a hidden page is shown, while something polls. */
  private readonly onVisible = (): void => { if (!document.hidden) this.refreshAll(POLL_MS - 100); };
  /** Each Mac's major macOS version, once its facts have said it. */
  private readonly majors = new Map<string, number>();
  /** When each machine was last asked for its version. */
  private readonly majorAsked = new Map<string, number>();
  /** The page's app icons, by content hash; shared by the picker and the window pills. */
  readonly icons: AppIcons;
  private readonly offIcons: () => void;

  /** Asks machines over `connection`; `hosts` is the canvas's current host list. */
  constructor(private readonly connection: StreamConnection, private readonly hosts: () => HostEntry[]) {
    this.icons = new AppIcons((actionId, input) => {
      // A socket that is between handshakes cannot send this optional fetch.
      if (!connection.isWelcomed) return Promise.reject(new Error("desktop connection unavailable"));
      return connection.call(actionId, input);
    });
    this.offIcons = this.icons.onChange(() => this.emit());
  }

  /** The hosts that can stream, in the canvas's own order. */
  streamable(): HostEntry[] { return this.hosts().filter(canStream); }

  /** The cached state of machine `id`, or `undefined` if it was never asked. */
  state(id: string): MachineState | undefined { return this.states.get(id); }

  onChange(listener: () => void): () => void { this.listeners.add(listener); return () => { this.listeners.delete(listener); }; }
  private emit(): void { for (const l of [...this.listeners]) l(); }

  /**
   * The major version of macOS on machine `id`, for words that name a System Settings pane. `undefined` until the
   * machine's own facts answered: the first look asks them, and `onChange` fires once the version is known.
   */
  macosMajor(id: string): number | undefined {
    const known = this.majors.get(id);
    const asked = this.majorAsked.get(id);
    if (known !== undefined || !this.connection.isWelcomed || (asked !== undefined && performance.now() - asked < VERSION_RETRY_MS)) return known;
    this.majorAsked.set(id, performance.now());
    void this.connection.call("remote.host.facts", { host_id: id }).then(
      (facts) => {
        const major = macosMajorOf(facts);
        if (major === undefined) return;
        this.majors.set(id, major);
        this.emit();
      },
      // The words stay general until a later look gets an answer.
      () => undefined,
    );
    return undefined;
  }

  /**
   * The call itself. A call made while the socket is down is never sent and would stay pending for ever (and, being shared,
   * would hold every later ask hostage), so it waits for the connection first and gives up after a few seconds.
   */
  private ask(machine: HostEntry): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      let off = (): void => undefined;
      const signal = this.lifetime.signal;
      const finish = (): void => { window.clearTimeout(timer); off(); signal.removeEventListener("abort", cancel); };
      const cancel = (): void => { finish(); reject(new Error("desktop inventory closed")); };
      const timer = window.setTimeout(() => { finish(); reject(new Error("no answer")); }, ASK_TIMEOUT_MS);
      signal.addEventListener("abort", cancel, { once: true });
      const go = (): void => {
        this.connection.call("desktop.windows", { host_id: machine.id }).then(
          (reply) => { finish(); resolve(reply); },
          (error: unknown) => { finish(); reject(error); },
        );
      };
      if (this.connection.isWelcomed) go();
      else { off = this.connection.onWelcome(() => { off(); go(); }); }
    });
  }

  /**
   * Asks one machine. Concurrent asks share the answer. A machine whose enrollment has no direct address (`direct: false`) is never
   * asked: it links over HTTPS only, so the ask could only fail, and the picker explains that it must be added again instead (#146).
   */
  refresh(machine: HostEntry): Promise<void> {
    if (machine.direct === false || this.lifetime.signal.aborted) return Promise.resolve();
    const running = this.inflight.get(machine.id);
    if (running) return running;
    const before = this.states.get(machine.id);
    if (!before) { this.states.set(machine.id, { machine, status: "loading", at: 0, failures: 0 }); this.emit(); }
    const job = this.ask(machine).then(
      (reply) => {
        if (this.lifetime.signal.aborted) return;
        const inventory = parseInventory(reply);
        const prev = this.states.get(machine.id);
        const unchanged = prev?.status === "ready" && prev.inventory && sameInventory(prev.inventory, inventory);
        this.states.set(machine.id, { machine, inventory, status: "ready", at: performance.now(), failures: 0 });
        if (!unchanged) this.emit();
      },
      () => {
        if (this.lifetime.signal.aborted) return;
        const prev = this.states.get(machine.id);
        this.states.set(machine.id, { machine, ...(prev?.inventory ? { inventory: prev.inventory } : {}), status: "error", at: performance.now(), failures: (prev?.failures ?? 0) + 1 });
        this.emit();
      },
    ).finally(() => { this.inflight.delete(machine.id); });
    this.inflight.set(machine.id, job);
    return job;
  }

  /**
   * Asks every streamable machine whose copy is older than `maxAge`. A machine whose last asks failed waits at least `retryAfter` its
   * failures, and a machine that was not streamable at the previous call (new, or back online) is asked at once.
   */
  refreshAll(maxAge = 0): void {
    const now = performance.now();
    const present = new Set<string>();
    for (const m of this.streamable()) {
      present.add(m.id);
      const s = this.states.get(m.id);
      const wait = s?.status === "error" ? Math.max(maxAge, retryAfter(s.failures)) : maxAge;
      if (!s || !this.present.has(m.id) || now - s.at >= wait) void this.refresh(m);
    }
    this.present = present;
  }

  /** Starts polling while something is looking (reference counted); `stop` ends it. Hidden pages ask nothing. */
  poll(): () => void {
    this.pollers++;
    this.refreshAll();
    if (!this.timer) {
      this.timer = window.setInterval(() => { if (!document.hidden) this.refreshAll(POLL_MS - 100); }, POLL_MS);
      document.addEventListener("visibilitychange", this.onVisible);
    }
    let stopped = false;
    return () => {
      if (stopped) return;
      stopped = true;
      if (--this.pollers <= 0) { window.clearInterval(this.timer); this.timer = 0; this.pollers = 0; document.removeEventListener("visibilitychange", this.onVisible); }
    };
  }

  /** Stops polling and clears machine state, listeners, and cached app icons. */
  dispose(): void { this.lifetime.abort(); window.clearInterval(this.timer); this.timer = 0; document.removeEventListener("visibilitychange", this.onVisible); this.listeners.clear(); this.states.clear(); this.majors.clear(); this.majorAsked.clear(); this.offIcons(); this.icons.dispose(); }
}
