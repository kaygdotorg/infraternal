/**
 * The product sessions service: terminal windows bound to real sessions, all on the one WebSocket (D183).
 *
 * Each terminal window gets its own `TerminalClient` (its own renderer, cursors and input queue) riding one
 * stream of the shared `MuxConnection`. Opening a window opens a new shell on the server; a window restored from
 * the canvas document re-attaches to the session it names. Closing a window detaches its stream and never ends
 * the session (D178).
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
import type { ConnectionPool, MuxConnection } from "../../connection";
import type { TerminalClient, TerminalHooks } from "../../terminal";
import { el } from "../dom";
import { createStatusRelay } from "../status";
import type { WindowModel } from "../model/types";
import type { HostPlatform } from "../../../../../packages/ui/src/host-icons";
import { ICON_INFO } from "../../../../../packages/ui/src/icons";
import { onDemand, whenIdle } from "../../on-demand";
import type { RefusalAction } from "../../terminal-refusal";
import type { HostEntry, LinkInfo, SessionBinding, SessionService } from "./adapter";
import type { ScreenCache } from "./screen-cache.on-demand";
import { reportShellExit } from "./exit-report";
import { isBrowserMeshPeerEnabled } from "../../browser-peer-flag";

/** The product's sessions service: terminal windows bound to real sessions, plus the host list the palette and sidebar read. */
export interface LiveSessionsOptions {
  core: CoreScreen;
  connection: MuxConnection;
  /** The sockets terminals share (the server takes 32 terminals per socket); without it every terminal uses `connection`. */
  pool?: ConnectionPool;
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
  dispose(): void;
}

/** How long a window may stay "connecting" before it says it cannot reach its host. Shorter than the server's own 60 s open wait, so the person hears first. */
const CONNECT_SLOW_MS = 10_000;

/** The sentence for a window that stayed connecting too long; it names the host and the quiet retry, and the strip adds the button. */
function cannotReach(hostName: string): string {
  return `Can't reach ${hostName.trim() || "this host"}. It keeps trying in the background.`;
}

/** Makes the sessions service for one signed-in page: it binds each terminal window to a terminal stream and keeps the admitted hosts. */
export function createLiveSessions(options: LiveSessionsOptions): LiveSessions {
  const { core, connection, host, pool } = options;
  const listeners = new Set<() => void>();
  const bindings = new Set<Binding>();
  const remotes = new Map<string, HostEntry & { address?: string }>();
  /** Phones and tablets: kept apart from `remotes` so nothing that opens shells can reach them (#580). */
  const deviceHosts = new Map<string, HostEntry & { address?: string }>();
  let firstHostUsed = false;
  let firstReported = false;
  let firstSettled = false;
  /** Slice 1 opens at most one terminal session over the opt-in browser mesh peer path (D163, #580). */
  let meshTerminalActive = false;
  const settle = (): void => { if (!firstSettled) { firstSettled = true; options.onFirstTerminalSettled?.(); } };
  let active: Binding | undefined;
  let serial = 0;
  // Once a shell has loaded the renderer, a split can reuse it without another import turn.
  let terminalModule: typeof import("../../terminal") | undefined;
  // The last known screens (screen-cache.on-demand.ts) load at idle; until then a switch simply has no picture to show.
  let cache: ScreenCache | undefined;
  let cacheRequested = false;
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
    /** The pending "Can't reach" watchdog, or 0. */
    private slowTimer = 0;
    /** Whether the window has been told it cannot reach its host (so it can be told when that ends). */
    private slow = false;
    /**
     * Starts the watchdog: a window that is still not connected after `CONNECT_SLOW_MS` stops looking like it is loading and
     * says it cannot reach its host, with a retry. The terminal keeps retrying on its own meanwhile; nothing is sent here.
     * A window that is already waiting keeps its running watchdog, so repeated link changes never push the deadline back.
     */
    private armSlow(): void {
      if (this.slowTimer !== 0 || this.disposed) return;
      this.slowTimer = window.setTimeout(() => {
        this.slowTimer = 0;
        // An ended session has its own state; a connected window has nothing to say.
        if (this.disposed || this.connected || this.retired) return;
        // A first window that never settles must not hold the host list back either (product.ts has its own fallback).
        settle();
        this.slow = true;
        this.unreachable?.(cannotReach(this.model.host));
      }, CONNECT_SLOW_MS);
    }
    /** Stops the watchdog, and takes the "Can't reach" notice down if it was showing. */
    private endSlow(): void {
      window.clearTimeout(this.slowTimer);
      this.slowTimer = 0;
      if (!this.slow) return;
      this.slow = false;
      this.unreachable?.(undefined);
    }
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

    retarget(model: WindowModel): boolean {
      const client = this.client;
      if (!client || !model.sessionId || this.disposed || model.hostId !== this.model.hostId) return false;
      this.retired = undefined;
      this.setConnected(false);
      this.keepScreen();
      this.painted = false;
      this.mark("retarget");
      this.showGhost();
      client.retarget(model.sessionId);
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
      this.mark("mount");
      this.showGhost();
      this.armSlow();
      void this.start();
    }

    /** The socket this window's terminal uses (taken from the pool, given back on dispose). */
    private conn: MuxConnection | undefined;
    /** Cleanup callback when this window owns the slice-1 browser mesh peer connection. */
    private disposeMesh: (() => void) | undefined;
    /** Abort controller cancelling an in-flight initial mesh join if this window disposes or hides. */
    private meshJoinAbort: AbortController | undefined;

    /** Opens the terminal client for this window (loading it on demand) and wires its hooks: attach, output, disconnects, exit, refusals and session ids. */
    private async start(): Promise<void> {
      const hostEl = this.hostEl;
      if (!hostEl) return;
      const first = !firstReported;
      firstReported = true;
      // A silent attached session needs inventory too; a one-shot grace lets an initial prompt paint first.
      const hooks: TerminalHooks = {
        ...(first ? options.firstHooks : {}),
        onAttached: (resumed, terminal) => { this.setConnected(true, resumed ? 300 : 0); this.mark("attached"); if (!firstSettled) window.setTimeout(() => requestAnimationFrame(() => requestAnimationFrame(settle)), 1000); if (first) options.firstHooks?.onAttached?.(resumed, terminal); },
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
        onSessionGone: (status) => { if (first) settle(); options.onSessionGone?.(this.model.host, this.model.sessionId ?? "", status); },
        onOpenRefused: (message, sessionList, action, calm) => {
          if (this.disposed) return true;
          if (first) settle();
          // The refusal is an answer: the window is not "slow" any more, it says why in its own strip.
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
      // Reserved before the module loads: windows restored together all ask now, and each must count against its socket.
      let terminalConn: MuxConnection = this.conn = pool && !this.disposed ? pool.acquire() : connection;
      // Load the terminal module concurrently so a slow or failing mesh join never stalls module load.
      const terminalModulePromise = import("../../terminal");
      // Opt-in browser mesh peer path (Settings → Developer, off by default, D163, #580):
      // a new terminal on an enrolled host (never the server's own) tries one WireGuard-encrypted
      // tunnel to that node over the relay while visible (through this browser's extension when it is linked,
      // #784 U7a; the module chooses), and falls back to /v1/ws on a failure,
      // except a roster-mode identity stop, which ends the window in its refusal state instead.
      const meshHost = this.model.hostId;
      if (
        isBrowserMeshPeerEnabled() &&
        !document.hidden &&
        !meshTerminalActive &&
        meshHost &&
        !this.model.sessionId &&
        !this.disposed
      ) {
        meshTerminalActive = true;
        const joinAbort = new AbortController();
        this.meshJoinAbort = joinAbort;
        let meshModule: typeof import("../../browser-peer.on-demand") | undefined;
        /** Show the stop in the window's refusal state; the terminal never opens on another path (D491). */
        const stopped = (): void => {
          const refusal = meshModule?.identityUnconfirmedRefusal(this.model.host);
          if (refusal) hooks.onOpenRefused?.(refusal.message, refusal.sessionList, refusal.action, false);
        };
        try {
          meshModule = await import("../../browser-peer.on-demand");
          const mesh = await meshModule.connectBrowserMeshMux({
            windowId: this.model.id,
            hostId: meshHost,
            sessionId: () => this.model.sessionId,
            signal: joinAbort.signal,
            onStopped: () => { this.disposeMesh = undefined; meshTerminalActive = false; if (!this.disposed) stopped(); },
          });
          if (this.meshJoinAbort === joinAbort) this.meshJoinAbort = undefined;
          if (this.disposed) {
            mesh.dispose();
            meshTerminalActive = false;
            return;
          }
          if (pool && this.conn) { pool.release(this.conn); this.conn = undefined; }
          terminalConn = mesh.connection;
          this.disposeMesh = () => { mesh.dispose(); meshTerminalActive = false; };
        } catch (error) {
          if (this.meshJoinAbort === joinAbort) this.meshJoinAbort = undefined;
          meshTerminalActive = false;
          // A roster-mode stop fails closed: no /v1/ws terminal for this window. Any other failure keeps D422's fallback.
          if (meshModule && error instanceof meshModule.MeshIdentityStop) {
            if (!this.disposed) { if (first) settle(); stopped(); }
            return;
          }
        }
      }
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
      this.setConnected(false);
      this.painted = false;
      this.endSlow();
      this.armSlow();
      this.client?.openNewSession();
    }

    /** The "Can't reach" strip's retry: attaches afresh (or opens, with no session yet) and starts the watchdog over. */
    retry(): void {
      const client = this.client;
      if (this.disposed || !client) return;
      this.endSlow();
      this.armSlow();
      if (this.model.sessionId) client.retarget(this.model.sessionId); else client.openNewSession();
    }

    /** Closes the window's terminal and timers and gives its socket back. The session keeps running on the host (D178). */
    dispose(): void {
      this.keepScreen();
      this.endGhost();
      window.clearTimeout(this.slowTimer);
      this.slowTimer = 0;
      window.clearTimeout(this.connectionStabilityTimer);
      this.connectionStabilityTimer = 0;
      this.disposed = true;
      bindings.delete(this);
      if (active === this) { active = undefined; core.setActiveTerminal(undefined); }
      this.unregister?.();
      if (pool && this.conn) { pool.release(this.conn); this.conn = undefined; }
      this.meshJoinAbort?.abort();
      this.meshJoinAbort = undefined;
      this.disposeMesh?.();
      this.disposeMesh = undefined;
      this.client?.dispose();
      this.client = undefined;
      this.status.dispose();
      // The screen's own host goes back to its parking place so the next first window can use it.
      if (this.hostEl === core.terminalHost) { firstHostUsed = false; this.hostEl.remove(); } else this.hostEl?.remove();
    }
  }

  return {
    bind(model, env): SessionBinding {
      const b = new Binding(model, env.changed, env.exited, env.showSessions, env.refused, env.connectionChanged, env.unreachable);
      bindings.add(b);
      return b;
    },
    open(hostName, opts): WindowModel {
      // Explicit UUIDs and splits preserve affinity even when host labels are duplicated.
      const explicit = opts?.from?.hostId ?? (isCanonicalUuid(hostName) ? hostName : undefined);
      const embeddedTarget = hostName === "embedded" || Boolean(opts?.from && !opts.from.hostId && !opts.from.noAccess && opts.from.host === host.name);
      const matches = [...remotes.values()].filter((entry) => entry.name === hostName);
      const remote = explicit ? remotes.get(explicit) : !embeddedTarget && matches.length === 1 && hostName !== host.name ? matches[0] : undefined;
      const local = !explicit && (embeddedTarget || hostName === host.name && matches.length === 0);
      return {
        id: `t-${randomUuid()}`, kind: "terminal", host: remote?.name ?? (local ? host.name : hostName),
        ...(remote ? { hostId: remote.id, ...(remote.user ? { user: remote.user } : {}), ...(remote.os ? { os: remote.os } : {}), ...(remote.address ? { address: remote.address } : {}) } : local ? { ...(host.user ? { user: host.user } : {}), ...(host.os ? { os: host.os } : {}) } : { noAccess: true }),
        ...(opts?.from ? { splitOf: opts.from.id } : {}),
        ...(opts?.session ? { sessionId: opts.session } : {}),
      };
    },
    registerHost(entry) {
      if (!isCanonicalUuid(entry.id)) throw new Error("Host identity is not valid.");
      remotes.set(entry.id, { ...entry });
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
      remotes.clear();
      for (const entry of entries) remotes.set(entry.id, { ...entry });
      for (const [id, entry] of retained) remotes.set(id, entry);
      for (const listener of listeners) listener();
      return removed;
    },
    forgetHost(id) { remotes.delete(id); for (const listener of listeners) listener(); },
    devices(): HostEntry[] { return [...deviceHosts.values()]; },
    hosts(): HostEntry[] { return [{ id: "embedded", name: host.name, ...(host.user ? { user: host.user } : {}), ...(host.os ? { os: host.os } : {}) }, ...remotes.values()]; },
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    activeClient: () => active?.client,
    markGone(host, sessionId, status) { for (const binding of bindings) binding.markGone(host, sessionId, status); },
    freeze(frozen) { for (const b of bindings) b.setFrozen(frozen); },
    dispose() { for (const b of [...bindings]) b.dispose(); bindings.clear(); },
  };
}
