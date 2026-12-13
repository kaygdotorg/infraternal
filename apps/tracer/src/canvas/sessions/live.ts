/**
 * The product sessions service: terminal windows bound to real sessions on their devices.
 *
 * Each terminal window gets its own `TerminalClient` (its own renderer, cursors and input queue) on its own private
 * connection to its device (D422 as amended, D491, #893): `browser-peer.on-demand.ts` leases an encrypted tunnel for
 * the window's current session on every connect. No terminal ever rides the server's `/v1/ws` socket, which carries
 * only the page's actions and events. Opening a window opens a new shell on the device; a window restored from the
 * canvas document re-attaches to the session it names. Closing a window detaches it and never ends the session (D178).
 *
 * When no private tunnel works the window says so in its strip and keeps trying (plan r2 §4): a passing failure on the
 * shared backoff, shown after `CONNECT_SLOW_MS`; a device that cannot serve private terminals yet (the server's own
 * device among them) at once, asked again every 5 minutes; a refusal at once, with no retry.
 *
 * A session the host no longer has is final (the server's Close 4404, #158): its terminal stops attaching and the
 * window shows the ended state, with one action that starts a new shell on the same host in the same window.
 *
 * Costs, because several terminals live on one page:
 * - A binding starts its terminal when the window first exists, but a window that is off screen or in another
 *   view is suspended (`setVisible(false)`): no drawing and no canvas backing store, so a phone holds about one
 *   screen of pixels. Output keeps flowing into the terminal state and credit keeps returning.
 * - Only the active window's terminal takes the keys (`core.setActiveTerminal`); all of them follow the theme
 *   and font (`core.registerTerminal`).
 * - The first window uses the screen's own terminal host element, so the page still has one `#terminal-host`.
 */
import { isCanonicalUuid, randomUuid } from "../../identifiers";
import { captureFocusIntent } from "../../../../../packages/ui/src/focus-intent";
import type { CoreScreen } from "../../core-screen";
import type { MuxConnection } from "../../connection";
import type { TerminalClient, TerminalHooks } from "../../terminal";
import { el } from "../dom";
import { createStatusRelay } from "../status";
import type { WindowModel } from "../model/types";
import type { HostPlatform } from "../../../../../packages/ui/src/host-icons";
import { ICON_INFO } from "../../../../../packages/ui/src/icons";
import { onDemand, whenIdle } from "../../on-demand";
import { privateWaitMessage, terminalRefusal, type RefusalAction, type TerminalRefusal } from "../../terminal-refusal";
import { ActionRefused } from "../../connection";
import type { HostEntry, LinkInfo, SessionBinding, SessionService } from "./adapter";
import type { ScreenCache } from "./screen-cache.on-demand";
// Preview builds only: production builds resolve this import to an empty module (build.ts, `leave-out-mockups`).
import { previewOwnDevice } from "../../mock-private-path.preview";
import { reportShellExit } from "./exit-report";
import { ConnectWatchdog } from "./connect-watchdog";
import type { OwnDeviceChoice } from "./own-device-choice";

/** The product's sessions service: terminal windows bound to real sessions, plus the host list the palette and sidebar read. */
export interface LiveSessionsOptions {
  core: CoreScreen;
  /** The page's `/v1/ws` control connection (actions and events); terminals never ride it. */
  connection: MuxConnection;
  /** The embedded host: its name, the person's login and, once the host has said, its system (the pill's mark). Remote hosts are registered only after admission. */
  host: { name: string; user?: string; os?: HostPlatform };
  /** `?predict=1`: the opt-in predictive echo. */
  predictiveEcho?: boolean;
  /** Extra terminal hooks (the latency probe) for the first terminal. */
  firstHooks?: TerminalHooks;
  /** Called with the first terminal once it is ready (the probe binds to it). */
  onFirstClient?: (client: TerminalClient) => void;
  /** Deferred account data starts after a terminal paints, or the initial terminal cannot open. */
  onFirstTerminalSettled?: () => void;
  /** Called when the window shows a session (restored or new). */
  onSessionCreated?: (sessionId: string) => void;
  /** Read-only startup discovery for a newly opened shell; never runs on reattachment. */
  onStartupSession?: (sessionId: string, hostId: string | undefined, host: string) => void;
  /** The host no longer has a window's session (#158): the inventory marks it ended and the window paints that. */
  onSessionGone?: (host: string, sessionId: string, status?: number) => void;
  /** A shell can report exit before this tab's explicit end request answers. */
  isEndingSession?: (sessionId: string) => boolean;
  /** Reads saved retirement before an asynchronously loaded stream attaches. */
  getEndedSession?: (host: string, sessionId: string) => { status?: number } | undefined;
  /**
   * Where the person's pick of the device the server runs on is kept (`own-device-choice.ts`). Without it nothing is
   * ever picked, and the server's name only reaches the built-in row.
   */
  ownDeviceChoice?: OwnDeviceChoice;
}

/** The live sessions service: the {@link SessionService} plus what the canvas needs to feed it hosts and devices. */
export interface LiveSessions extends SessionService {
  /** The terminal of the active window, for callers outside the canvas. */
  activeClient(): TerminalClient | undefined;
  /** Applies an authoritative inventory removal to every open window for the session. */
  markGone(host: string, sessionId: string, status?: number): void;
  /** Registers a known UUID that this page may open; readable labels never become routing authority. */
  registerHost(host: HostEntry & { address?: string }): void;
  forgetHost(id: string): void;
  /** The phones and tablets from the last inventory, apart from {@link SessionService.hosts} (#580). */
  devices(): HostEntry[];
  /** Replaces remote admission while keeping locally enrolled hosts whose setup has not finished; returns removed identities. */
  replaceHosts(hosts: (HostEntry & { address?: string })[], keepWhileSettingUp?: readonly string[]): string[];
  /** The installation ID of the device the person chose as the server's computer, or `undefined` (§7.4). */
  ownDevice(): string | undefined;
  /**
   * Choose the listed device `id` as the server's computer, or clear the choice with `undefined`. An ID this page
   * doesn't list, or a device that was retired, is refused and changes nothing; returns whether the choice changed.
   */
  chooseOwnDevice(id: string | undefined): boolean;
  dispose(): void;
}

/** How long a window may stay "connecting" before it says it cannot reach its device privately. */
const CONNECT_SLOW_MS = 10_000;

/** The private-connection module: loaded with the first terminal, kept for the page. */
type MeshModule = typeof import("../../browser-peer.on-demand");

/** True only in builds made with INFRATERNAL_CLUSTERS_PREVIEW=1 (see build.ts); undefined under `bun test`. */
declare const __CLUSTERS_PREVIEW__: boolean;

/**
 * The test double's probe for the server's own device, or `undefined` where the build left the preview module out
 * (production builds resolve its import to an empty module: build.ts, `leave-out-mockups`).
 */
const ownDeviceProbe = previewOwnDevice as typeof previewOwnDevice | undefined;

/** Makes the sessions service for one signed-in page: it binds each terminal window to a terminal stream and keeps the admitted hosts. */
export function createLiveSessions(options: LiveSessionsOptions): LiveSessions {
  const { core, host } = options;
  const listeners = new Set<() => void>();
  const bindings = new Set<Binding>();
  const remotes = new Map<string, HostEntry & { address?: string }>();
  /** Phones and tablets: kept apart from `remotes` so nothing that opens shells can reach them (#580). */
  const deviceHosts = new Map<string, HostEntry & { address?: string }>();
  let firstHostUsed = false;
  let firstReported = false;
  let firstSettled = false;
  const settle = (): void => { if (!firstSettled) { firstSettled = true; options.onFirstTerminalSettled?.(); } };
  let active: Binding | undefined;
  let serial = 0;
  // Once a shell has loaded the renderer, a split can reuse it without another import turn.
  let terminalModule: typeof import("../../terminal") | undefined;
  // The last known screens (screen-cache.on-demand.ts) load at idle; until then a switch simply has no picture to show.
  let cache: ScreenCache | undefined;
  let cacheRequested = false;
  /**
   * What this browser last learned, from its windows' private connections, about opening terminals on each device
   * (`HostEntry.privatePath`). Set by a window that heard "not yet" or `unverified`; cleared once a window opens or is only
   * waiting out a passing failure. The server's own device needs no entry: it never has a private route yet.
   */
  const privatePaths = new Map<string, NonNullable<HostEntry["privatePath"]>>();
  const notePrivatePath = (hostId: string | undefined, state: HostEntry["privatePath"]): void => {
    if (!hostId || privatePaths.get(hostId) === state) return;
    if (state) privatePaths.set(hostId, state); else privatePaths.delete(hostId);
    for (const listener of listeners) listener();
  };
  /**
   * Whether the server's own device has a private path. Never in a product build: the constant below folds to `false`
   * and the bundler drops the check. A preview build served by the test double gets one (`mock-private-path.preview.ts`),
   * so its New terminal is not dimmed there; the probe is the one the double's terminals use (`previewOwnDevice`).
   */
  let ownDevicePrivate = false;
  if (typeof __CLUSTERS_PREVIEW__ !== "undefined" && __CLUSTERS_PREVIEW__ && ownDeviceProbe) {
    void ownDeviceProbe().then((has) => {
      if (!has || ownDevicePrivate) return;
      ownDevicePrivate = true;
      for (const listener of listeners) listener();
    }, () => undefined);
  }
  /** A device came back online in the list: its windows that are still trying ask at once (plan r2 §4). */
  const deviceBack = (hostId: string): void => { for (const binding of bindings) binding.deviceBack(hostId); };
  const warmCache = (): void => {
    if (cacheRequested) return;
    cacheRequested = true;
    whenIdle(() => { void onDemand(() => import("./screen-cache.on-demand")).then((m) => { cache = m.createScreenCache(); }, () => { cacheRequested = false; }); });
  };

  class Binding implements SessionBinding {
    client: TerminalClient | undefined;
    private hostEl: HTMLElement | undefined;
    private readonly status = createStatusRelay(core.toast);
    private unregister: (() => void) | undefined;
    private disposed = false;
    private visible = true;
    private activeNow = false;
    private painted = false;
    private retired: { status?: number } | undefined;
    private dropGhost: (() => void) | undefined;
    private ghostTimer = 0;
    private connectionStabilityTimer = 0;
    private connectedNow = false;
    /** The host link missed a reply but is kept (#234): the pill reads reconnecting until it answers or retires. */
    private doubted = false;
    get connected(): boolean { return this.connectedNow && !this.doubted; }
    // The finer state of the link for the window's connection indicator (adapter.ts `LinkInfo`).
    private everConnected = false;
    private resumedAt: number | undefined;
    private approximateAt: number | undefined;
    private heldKeys = 0;
    /** The D309 watch says the replayed screen may be out of date; the window shows an icon in its pill. */
    private staleScreen = false;
    /** What the window's indicator and pill icon are decided from. */
    get link(): LinkInfo { return { everConnected: this.everConnected, resumedAt: this.resumedAt, approximateAt: this.approximateAt, staleScreen: this.staleScreen, heldKeys: this.heldKeys }; }
    /** Notes that the host link missed a reply but is kept, so the pill reads reconnecting until it answers or retires. */
    private setDoubted(doubted: boolean): void {
      if (doubted === this.doubted) return;
      const before = this.connected;
      this.doubted = doubted;
      if (before !== this.connected) this.linkChanged();
    }
    /** Records whether this window's stream is attached. A resumed stream waits `settleMs` before it counts as live, so a failed retry never flashes green. */
    private setConnected(connected: boolean, settleMs = 0): void {
      if (!connected) {
        window.clearTimeout(this.connectionStabilityTimer);
        this.connectionStabilityTimer = 0;
      } else if (!this.connectedNow && settleMs > 0) {
        // A resumed stream must survive a short settle window before its pill turns live; failed retries
        // therefore leave one steady connecting state instead of a one-frame green flash.
        if (this.connectionStabilityTimer === 0) {
          this.connectionStabilityTimer = window.setTimeout(() => {
            this.connectionStabilityTimer = 0;
            if (!this.disposed) this.setConnected(true);
          }, settleMs);
        }
        return;
      }
      if (connected === this.connectedNow) return;
      const before = this.connected;
      this.connectedNow = connected;
      // A dropped or retargeted link replaces the doubt; a fresh attach starts undoubted.
      if (!connected) { this.doubted = false; this.approximateAt = undefined; this.resumedAt = undefined; }
      else { if (this.everConnected) this.resumedAt = performance.now(); this.everConnected = true; }
      if (before !== this.connected) this.linkChanged();
    }
    /** Tells the window the link changed, and keeps the "Can't reach" watchdog in step: running while not connected, stopped once connected. */
    private linkChanged(): void {
      this.connectionChanged?.();
      if (this.connected) this.endSlow(); else this.armSlow();
    }
    /**
     * The "Can't reach" watchdog (connect-watchdog.ts): a window still not connected after `CONNECT_SLOW_MS` says it
     * cannot reach its device, with a retry. It never runs while the tab is hidden, and never fires over a refusal or
     * an ended session.
     */
    private readonly watchdog = new ConnectWatchdog({
      delayMs: CONNECT_SLOW_MS,
      hidden: () => typeof document !== "undefined" && document.hidden === true,
      shouldFire: () => !this.disposed && !this.connected && !this.retired && !this.refusedNow,
      show: () => {
        // A first window that never settles must not hold the host list back either (product.ts has its own fallback).
        settle();
        this.unreachable?.(this.waitMessage());
      },
      clear: () => this.unreachable?.(undefined),
    });
    /** The window shows a refusal: the watchdog has nothing to add until the person asks again. */
    private refusedNow = false;
    /** Starts the watchdog (a running one keeps its deadline). */
    private armSlow(): void { if (!this.disposed) this.watchdog.arm(); }
    /** Stops the watchdog, and takes the "Can't reach" notice down if it was showing. */
    private endSlow(): void { this.watchdog.end(); }
    /** The tab was hidden or shown: the watchdog parks while hidden and starts afresh when shown. */
    private readonly onVisibility = (): void => this.watchdog.visibilityChanged();
    /** Marks for the switch timeline (`sw:<n>:<step>`); a few microseconds each, read by the real specs. */
    private readonly n = ++serial;
    private mark(step: string): void { performance.mark(`sw:${this.n}:${step}`); }

    /** Binds one window's model to the callbacks the canvas gave it: saving, exit, the session picker, refusals, link changes and the unreachable notice. */
    constructor(private readonly model: WindowModel, private readonly changed: () => void, private readonly exited: ((status: number) => void) | undefined, private readonly showSessions?: (event?: MouseEvent) => void, private readonly refused?: (message: string, action?: RefusalAction, calm?: boolean) => boolean, private readonly connectionChanged?: () => void, private readonly unreachable?: (message: string | undefined) => void) {}

    /** Keeps a picture of this terminal's screen as its session's last known one (only while it is drawn). */
    private keepScreen(): void {
      const id = this.client?.sessionUuid;
      const canvas = this.client?.canvas;
      if (cache && id && canvas && this.painted && this.visible) cache.capture(id, canvas);
    }
    /** Puts the last known screen of the session this binding is about to show over its terminal, in the same frame. */
    private showGhost(): void {
      this.endGhost();
      const id = this.model.sessionId;
      if (!cache || !id || !this.hostEl) return;
      this.dropGhost = cache.ghost(id, this.hostEl);
      if (this.dropGhost) this.ghostTimer = window.setTimeout(() => this.endGhost(), 6000);
      if (this.dropGhost) { this.mark("ghosted"); requestAnimationFrame(() => this.mark("ghost")); }
    }
    private endGhost(): void { window.clearTimeout(this.ghostTimer); this.dropGhost?.(); this.dropGhost = undefined; }

    /**
     * Shows another session of the same device in this window, without a new renderer: false when the window can't (no
     * terminal yet, no session, another device). A fresh tunnel is leased for the new session.
     */
    retarget(model: WindowModel): boolean {
      const client = this.client;
      if (!client || !model.sessionId || this.disposed || model.hostId !== this.model.hostId) return false;
      this.retired = undefined;
      this.refusedNow = false;
      this.setConnected(false);
      this.keepScreen();
      this.painted = false;
      this.mark("retarget");
      this.showGhost();
      const sessionId = model.sessionId;
      // The tunnel was leased for the old session: a fresh one is leased for the new (plan r2 §3), with one ask.
      this.restartConnection(() => client.retarget(sessionId));
      return true;
    }

    /** Puts the terminal's host element in the window body, shows the last known screen, starts the unreachable watchdog and begins opening the terminal. */
    mount(body: HTMLElement): void {
      let hostEl: HTMLElement;
      if (!firstHostUsed) {
        // The screen's own host keeps the page's one #terminal-host.
        firstHostUsed = true;
        hostEl = core.terminalHost;
        hostEl.replaceChildren();
      } else {
        hostEl = el("div", "terminal-host");
        hostEl.setAttribute("role", "application");
        hostEl.setAttribute("aria-label", "Remote terminal");
        hostEl.tabIndex = 0;
        hostEl.setAttribute("data-captures-keys", "");
      }
      this.hostEl = hostEl;
      body.append(hostEl);
      if (typeof document !== "undefined") document.addEventListener("visibilitychange", this.onVisibility);
      this.mark("mount");
      this.showGhost();
      this.armSlow();
      void this.start();
    }

    /** The window's own private connection to its device (plan r2 §3): made when the terminal starts, ended on dispose. */
    private mesh: import("../../browser-peer.on-demand").MeshTerminalConnection | undefined;
    /** The private-connection module, once loaded. */
    private meshModule: MeshModule | undefined;
    /** The terminal's hooks, kept so a refusal from the private connection reaches the window like one from the device. */
    private hooks: TerminalHooks | undefined;
    /** What the window is waiting for while it has no tunnel: a passing failure, or a device that can't serve one yet. */
    private waiting: "temporary" | "not-yet" = "temporary";

    /** The strip's sentence while the window keeps trying (plan r2 §4); `{device}` is the window's device name. */
    private waitMessage(): string {
      return privateWaitMessage(this.waiting, this.model.host);
    }

    /** Shows a refusal in the window's strip (or a toast), as a refused open does; nothing retries by itself. */
    private showRefusal(refusal: TerminalRefusal): void {
      if (this.disposed) return;
      this.refusedNow = true;
      this.endSlow();
      this.hooks?.onOpenRefused?.(refusal.message, refusal.sessionList, refusal.action, refusal.calm === true);
    }

    /**
     * Reacts to the private connection's state (see `MeshTerminalState`): a device that can't serve private terminals
     * yet says so at once; a passing failure waits for the watchdog; a refusal or an identity stop shows its refusal; an
     * ended session shows the ended state.
     */
    private meshState(state: import("../../browser-peer.on-demand").MeshTerminalState): void {
      if (this.disposed) return;
      const m = this.meshModule;
      // The connection is trying again (an anchor arrived, or the person asked): an earlier refusal no longer holds.
      if (state.kind === "open" || state.kind === "waiting") this.refusedNow = false;
      // What the Console list shows for the device: only "not yet" and `unverified` dim its New terminal.
      if (state.kind === "open") notePrivatePath(this.model.hostId, undefined);
      else if (state.kind === "waiting") notePrivatePath(this.model.hostId, state.reason === "no_private_route" ? "not-yet" : undefined);
      else if (state.kind === "refused" && state.reason === "unverified") notePrivatePath(this.model.hostId, "unverified");
      switch (state.kind) {
        case "open": return;
        case "waiting": {
          this.waiting = state.reason === "no_private_route" ? "not-yet" : "temporary";
          // An ended window keeps its ended notice: a late waiting state is no reason to say "Can't reach" over it (#909).
          if (this.retired) return;
          // An answer, not slowness: say it now (and keep the words current if the reason changed).
          if (this.waiting === "not-yet" || this.watchdog.showing) this.watchdog.showNow();
          else this.armSlow();
          return;
        }
        case "stopped": {
          if (m) this.showRefusal(m.identityUnconfirmedRefusal(this.model.host));
          return;
        }
        case "refused": {
          switch (state.reason) {
            case "session_gone":
              this.retired = {};
              // An ended session has its own state: no "Can't reach" notice over it, now or later.
              this.endSlow();
              this.setConnected(false);
              if (this.client) this.client.markSessionGone();
              else this.hooks?.onSessionGone?.();
              return;
            case "unverified":
              if (m) this.showRefusal(m.unverifiedRefusal(this.model.host));
              return;
            case "account_unconfirmed":
              if (m) this.showRefusal(m.accountUnconfirmedRefusal());
              return;
            default:
              // permission and the device's own refusals: the copy a refused open already shows.
              this.showRefusal(terminalRefusal(new ActionRefused(undefined, state.reason), this.model.host, true));
          }
        }
      }
    }

    /**
     * The device came back online in the list: a window still trying asks at once instead of at the end of its wait.
     * A refused or stopped window stays as it is; only the person, or a gained anchor for `unverified`, asks again.
     */
    deviceBack(hostId: string): void {
      if (!this.disposed && this.model.hostId === hostId) this.mesh?.retryIfWaiting();
    }

    /** Opens the terminal client for this window (loading it on demand) and wires its hooks: attach, output, disconnects, exit, refusals and session ids. */
    private async start(): Promise<void> {
      const hostEl = this.hostEl;
      if (!hostEl) return;
      const first = !firstReported;
      firstReported = true;
      // A silent attached session needs inventory too; a one-shot grace lets an initial prompt paint first.
      const hooks: TerminalHooks = {
        ...(first ? options.firstHooks : {}),
        onAttached: (resumed, terminal) => { this.refusedNow = false; this.setConnected(true, resumed ? 300 : 0); this.mark("attached"); if (!firstSettled) window.setTimeout(() => requestAnimationFrame(() => requestAnimationFrame(settle)), 1000); if (first) options.firstHooks?.onAttached?.(resumed, terminal); },
        onPaintedOutput: (bytes, at, sequence) => { if (!firstSettled && this.client?.readScreenText().trim()) settle(); if (!this.painted) { this.painted = true; this.mark("painted"); this.endGhost(); } if (first) options.firstHooks?.onPaintedOutput?.(bytes, at, sequence); },
        onLinkDoubt: (doubted) => this.setDoubted(doubted),
        onApproximate: () => { this.approximateAt = performance.now(); this.connectionChanged?.(); },
        onStaleScreen: (stale) => { if (stale !== this.staleScreen) { this.staleScreen = stale; this.connectionChanged?.(); } },
        onInputHeld: (keys) => { if (keys !== this.heldKeys) { this.heldKeys = keys; this.connectionChanged?.(); } },
        onDisconnected: (forced) => { this.setConnected(false); if (first) options.firstHooks?.onDisconnected?.(forced); },
        onExited: (status) => {
          const id = this.model.sessionId;
          reportShellExit(options.onSessionGone, this.model.host, id, status);
          if (id && options.isEndingSession?.(id)) {
            // The terminal sets its status just before calling this hook. Clear it before the toast relay sees it.
            this.status.element.textContent = "";
          } else this.exited?.(status);
          if (first) options.firstHooks?.onExited?.(status);
        },
        // The ghost of the last screen sits in the host element, which the ended state hides.
        onSessionGone: (status) => {
          if (first) settle();
          // The device's final answer: the window shows its ended state, and the "Can't reach" watchdog that has run
          // since mount must neither fire over it later nor stay up from before (#909). Stopping it first matters: its
          // clear takes the window's notice down, and the ended notice comes after, through the inventory.
          this.retired = status === undefined ? (this.retired ?? {}) : { status };
          this.endSlow();
          options.onSessionGone?.(this.model.host, this.model.sessionId ?? "", status);
        },
        onOpenRefused: (message, sessionList, action, calm) => {
          if (this.disposed) return true;
          if (first) settle();
          // The refusal is an answer: the window is not "slow" any more, it says why in its own strip.
          this.refusedNow = true;
          this.endSlow();
          // A new shell that was refused has no session and none is coming: the window leaves the saved layout
          // rather than holding its birth as "waiting for a session id" (and the "Not saved" status with it, #395).
          if (!this.model.sessionId && !this.model.openRefused) { this.model.openRefused = true; this.changed(); }
          if (this.refused?.(message, action, calm)) return true;
          // A refusal that names a way forward is long (about 150 characters); the default 4.2 s is too short to read it.
          core.toast.show({ message, ...(calm ? { icon: ICON_INFO } : { tone: "error" as const }), duration: sessionList ? 0 : Math.max(4200, message.length * 70),
            ...(sessionList && this.showSessions ? { action: { label: "Sessions", onSelect: this.showSessions } } : {}),
          });
          return true;
        },
        onSessionCreated: (id, account) => {
          this.retired = undefined;
          this.model.sessionId = id;
          if (account) this.model.openedAccount = { sessionId: id, account };
          else delete this.model.openedAccount;
          delete this.model.openRefused;
          this.changed();
          options.onSessionCreated?.(id);
          options.onStartupSession?.(id, this.model.hostId, this.model.host);
        },
      };
      this.hooks = hooks;
      // Load the terminal module concurrently with the private-connection module.
      const terminalModulePromise = import("../../terminal");
      // Awaited below; this keeps a failure from surfacing as unhandled when the window ends first.
      terminalModulePromise.catch(() => undefined);
      try {
        this.meshModule ??= await import("../../browser-peer.on-demand");
      } catch {
        if (first && !this.disposed) settle();
        if (!this.disposed) core.toast.show({ message: "Could not open the terminal. Try again.", tone: "error", duration: 5000 });
        return;
      }
      if (this.disposed) return;
      // Every terminal, new or restored, first or tenth, visible or not, rides its own private connection (plan r2 §3,
      // r6 §4). It asks nothing until the terminal opens its stream, and nothing while the tab is hidden; the server's
      // own device (no `hostId`) is answered "not yet" without a lease.
      const mesh = this.meshModule.createMeshTerminalConnection({
        windowId: this.model.id,
        hostId: this.model.hostId,
        sessionId: () => this.model.sessionId,
        // A new-shell lease names its session before the tunnel opens, so a retry after a failed tunnel attaches to it.
        onLeaseSession: (id) => {
          if (this.disposed || this.model.sessionId === id) return;
          this.model.sessionId = id;
          delete this.model.openRefused;
          this.changed();
        },
        onState: (state) => this.meshState(state),
      });
      this.mesh = mesh;
      const terminalConn = mesh.connection;
      // Capture before awaiting the terminal module: typing into another surface
      // while the terminal module loads must cancel restore focus permanently.
      const focusIntent = captureFocusIntent(document);
      try {
        const { TerminalClient } = (terminalModule ??= await terminalModulePromise);
        if (this.disposed) return;
        const client = await TerminalClient.open({
          // Only the currently selected window may take initial focus. open()
          // also cancels this intent if the person interacts during its waits.
          shouldFocusOnOpen: () => focusIntent.isCurrent() && this.activeNow && !this.disposed,
          host: hostEl,
          hostName: this.model.host,
          screen: core.stage,
          status: this.status.element,
          theme: core.theme(),
          font: core.font(),
          connection: terminalConn,
          hooks,
          ...(this.model.hostId ? { hostId: this.model.hostId } : {}),
          ...(options.predictiveEcho ? { predictiveEcho: true } : {}),
          ...(this.model.sessionId ? { attachSessionId: this.model.sessionId } : {}),
          getEndedSession: () => {
            if (this.retired) return this.retired;
            const id = this.model.sessionId;
            const ended = id ? options.getEndedSession?.(this.model.host, id) : undefined;
            if (ended) this.retired = ended;
            return this.retired;
          },
          onInputActivity: () => core.onInputActivity(),
          onScroll: (scrolled) => { if (active === this) core.setScrolled(scrolled); },
        });
        if (this.disposed) { client.dispose(); return; }
        this.client = client;
        this.mark("client");
        warmCache();
        this.unregister = core.registerTerminal(client);
        if (this.activeNow) core.setActiveTerminal(client);
        if (!this.visible) client.setSuspended(true);
        if (this.retired) { client.markSessionGone(this.retired.status); if (first) settle(); }
        if (first) options.onFirstClient?.(client);
      } catch {
        if (first && !this.disposed) settle();
        if (!this.disposed) core.toast.show({ message: "Could not open the terminal. Try again.", tone: "error", duration: 5000 });
      } finally {
        focusIntent.dispose();
      }
    }

    focus(): void {
      this.client?.focus();
    }

    markGone(host: string, sessionId: string, status?: number): void {
      if (this.model.host !== host || this.model.sessionId !== sessionId) return;
      this.retired = status === undefined ? {} : { status };
      this.setConnected(false);
      this.client?.markSessionGone(status);
    }

    setActive(isActive: boolean): void {
      this.activeNow = isActive;
      if (isActive) {
        active = this;
        this.client?.setFrozen(false);
        if (this.client) core.setActiveTerminal(this.client);
      } else if (active === this) {
        active = undefined;
        core.setActiveTerminal(undefined);
      }
    }

    /** Holds the terminal's drawing while the camera moves (the active window is never held). */
    setFrozen(frozen: boolean): void { this.client?.setFrozen(frozen && active !== this); }

    setVisible(visible: boolean): void {
      this.visible = visible;
      // A picture is a canvas that holds pixels: off screen it goes (the terminal repaints from its own state when shown).
      if (!visible) this.endGhost();
      this.client?.setSuspended(!visible);
    }

    refit(): void { this.client?.refit(); }

    wheelUse(deltaY: number): boolean | undefined { return this.client?.wheelUse(deltaY); }

    /** Starts a new shell on the same host in this same window, after its session ended or a refusal; the renderer and layout stay. */
    openNew(): void {
      this.retired = undefined;
      this.refusedNow = false;
      // The next lease opens a new shell; it must never ask over a tunnel bound to the old session (plan r3).
      delete this.model.sessionId;
      this.setConnected(false);
      this.painted = false;
      this.endSlow();
      this.armSlow();
      this.restartConnection(() => this.client?.openNewSession());
    }

    /**
     * The "Can't reach" strip's retry: asks for a fresh private connection now, attaching afresh (or opening, with no
     * session yet), and starts the watchdog over. It works before the terminal exists too: the connection is made first
     * and simply has not succeeded yet.
     */
    retry(): void {
      if (this.disposed) return;
      this.refusedNow = false;
      this.endSlow();
      this.armSlow();
      const client = this.client;
      const sessionId = this.model.sessionId;
      this.restartConnection(() => { if (client) { if (sessionId) client.retarget(sessionId); else client.openNewSession(); } });
    }

    /**
     * Leases a fresh tunnel and restarts the terminal's stream on it with one ask (`MuxConnection.reconnectFor`):
     * `restart` runs after the new ask is pending. Without a private connection yet, `restart` simply runs.
     */
    private restartConnection(restart: () => void): void {
      const connection = this.mesh?.connection;
      if (connection) connection.reconnectFor(restart);
      else restart();
    }

    /** Closes the window's terminal, its private connection and its timers. The session keeps running on the device (D178). */
    dispose(): void {
      this.keepScreen();
      this.endGhost();
      this.watchdog.dispose();
      if (typeof document !== "undefined") document.removeEventListener("visibilitychange", this.onVisibility);
      window.clearTimeout(this.connectionStabilityTimer);
      this.connectionStabilityTimer = 0;
      this.disposed = true;
      bindings.delete(this);
      if (active === this) { active = undefined; core.setActiveTerminal(undefined); }
      this.unregister?.();
      this.mesh?.dispose();
      this.mesh = undefined;
      this.client?.dispose();
      this.client = undefined;
      this.status.dispose();
      // The screen's own host goes back to its parking place so the next first window can use it.
      if (this.hostEl === core.terminalHost) { firstHostUsed = false; this.hostEl.remove(); } else this.hostEl?.remove();
    }
  }

  /**
   * The server's own computer once it is linked as an ordinary device (D512, #901 G3): the device the person chose for
   * it (§7.4), found by its installation ID alone. Its infraternal agent opens terminals like any other device, so it
   * takes the place of the built-in row that can't. A name never finds it: any device can call itself like the server,
   * and a rename changes nothing (Astra G3 P1). Nothing chosen, or the chosen device not listed: there is none.
   *
   * Only a device the Console would list counts: a pending one (still being set up) can't open terminals yet, and the
   * Console leaves it out (`consoleHosts`), so hiding the built-in row for it would leave the server with no row at all
   * (Astra G3 P2). The choice is kept meanwhile; the device takes over once it is active.
   */
  const linkedOwnDevice = (): (HostEntry & { address?: string }) | undefined => {
    const chosen = options.ownDeviceChoice?.get();
    const entry = chosen ? remotes.get(chosen) : undefined;
    return entry && !entry.state && !entry.device ? entry : undefined;
  };
  /** Drop the choice when its device left (removed, or retired and unreachable): the built-in row comes back. */
  const dropOwnDeviceUnless = (kept: (id: string) => boolean): void => {
    const chosen = options.ownDeviceChoice?.get();
    if (chosen && !kept(chosen)) options.ownDeviceChoice?.set(undefined);
  };

  return {
    bind(model, env): SessionBinding {
      const b = new Binding(model, env.changed, env.exited, env.showSessions, env.refused, env.connectionChanged, env.unreachable);
      bindings.add(b);
      return b;
    },
    open(hostName, opts): WindowModel {
      // Explicit UUIDs and splits preserve affinity even when host labels are duplicated.
      const explicit = opts?.from?.hostId ?? (isCanonicalUuid(hostName) ? hostName : undefined);
      // A window that has no device (no access) opens its splits and new windows with none either, before any name is
      // looked up: a name alone never gives it one, the server's name included (Astra G3 P2).
      const refused = Boolean(opts?.from && !opts.from.hostId && opts.from.noAccess);
      const embeddedTarget = hostName === "embedded" || Boolean(opts?.from && !opts.from.hostId && !opts.from.noAccess && opts.from.host === host.name);
      const matches = [...remotes.values()].filter((entry) => entry.name === hostName);
      // The server's name, or a split of its built-in row, goes to the linked own computer when there is one (D512).
      const linked = linkedOwnDevice();
      const ownName = embeddedTarget || hostName === host.name;
      const remote = refused ? undefined : explicit ? remotes.get(explicit) : ownName ? linked : matches.length === 1 ? matches[0] : undefined;
      const local = !refused && !explicit && !linked && (embeddedTarget || hostName === host.name && matches.length === 0);
      return {
        id: `t-${randomUuid()}`, kind: "terminal", host: remote?.name ?? (local ? host.name : hostName),
        ...(remote ? { hostId: remote.id, ...(remote.user ? { user: remote.user } : {}), ...(remote.os ? { os: remote.os } : {}), ...(remote.address ? { address: remote.address } : {}) } : local ? { ...(host.user ? { user: host.user } : {}), ...(host.os ? { os: host.os } : {}) } : { noAccess: true }),
        ...(opts?.from ? { splitOf: opts.from.id } : {}),
        ...(opts?.session ? { sessionId: opts.session } : {}),
      };
    },
    registerHost(entry) {
      if (!isCanonicalUuid(entry.id)) throw new Error("Host identity is not valid.");
      const wasOffline = remotes.get(entry.id)?.online === false;
      remotes.set(entry.id, { ...entry });
      if (wasOffline && entry.online !== false) deviceBack(entry.id);
      for (const listener of listeners) listener();
    },
    replaceHosts(all, keepWhileSettingUp = []) {
      const ids = new Set(all.map((entry) => entry.id));
      if (all.some((entry) => !isCanonicalUuid(entry.id)) || ids.size !== all.length) throw new Error("Host inventory is not valid.");
      const entries = all.filter((entry) => !entry.device);
      deviceHosts.clear();
      for (const entry of all) if (entry.device) deviceHosts.set(entry.id, { ...entry });
      const keeping = new Set(keepWhileSettingUp.filter(isCanonicalUuid));
      const retained = [...remotes].filter(([id]) => keeping.has(id) && !ids.has(id));
      const removed = [...remotes.keys()].filter((id) => !ids.has(id) && !keeping.has(id));
      const wasOffline = [...remotes.values()].filter((entry) => entry.online === false).map((entry) => entry.id);
      remotes.clear();
      for (const entry of entries) remotes.set(entry.id, { ...entry });
      for (const [id, entry] of retained) remotes.set(id, entry);
      for (const id of wasOffline) if (remotes.has(id) && remotes.get(id)?.online !== false) deviceBack(id);
      // This list is the server's whole inventory: a chosen device missing from it was removed.
      dropOwnDeviceUnless((id) => remotes.has(id) && remotes.get(id)?.state !== "retired-unreachable");
      for (const listener of listeners) listener();
      return removed;
    },
    forgetHost(id) {
      remotes.delete(id);
      dropOwnDeviceUnless((chosen) => chosen !== id);
      for (const listener of listeners) listener();
    },
    ownDevice: () => options.ownDeviceChoice?.get(),
    chooseOwnDevice(id) {
      const choice = options.ownDeviceChoice;
      if (!choice || choice.get() === id) return false;
      if (id !== undefined) {
        const entry = remotes.get(id);
        if (!entry || entry.device || entry.state === "retired-unreachable") return false;
      }
      choice.set(id);
      for (const listener of listeners) listener();
      return true;
    },
    devices(): HostEntry[] { return [...deviceHosts.values()]; },
    hosts(): HostEntry[] {
      // The server's own device can't serve private terminals yet (plan r2 §3): its terminals always wait "not yet",
      // except in a preview build against the test double, which plays that device (`ownDevicePrivate`). Once that
      // computer is linked as an ordinary device (D512), its row is the only one: a second "not yet" row would hide it.
      const withPrivatePath = (entry: HostEntry): HostEntry => {
        const privatePath = privatePaths.get(entry.id);
        return privatePath ? { ...entry, privatePath } : entry;
      };
      if (linkedOwnDevice()) return [...remotes.values()].map(withPrivatePath);
      const embedded: HostEntry = { id: "embedded", name: host.name, ...(ownDevicePrivate ? {} : { privatePath: "not-yet" as const }), ...(host.user ? { user: host.user } : {}), ...(host.os ? { os: host.os } : {}) };
      return [embedded, ...[...remotes.values()].map(withPrivatePath)];
    },
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    activeClient: () => active?.client,
    markGone(host, sessionId, status) { for (const binding of bindings) binding.markGone(host, sessionId, status); },
    freeze(frozen) { for (const b of bindings) b.setFrozen(frozen); },
    dispose() { for (const b of [...bindings]) b.dispose(); bindings.clear(); },
  };
}
