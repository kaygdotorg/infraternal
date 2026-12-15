/**
 * The sessions adapter: how terminal windows meet real sessions (D178, D183).
 *
 * The canvas never talks to the protocol. It asks a `SessionService` to bind a window's model to a session and
 * gets a `SessionBinding` back. The product service (`live.ts`) binds to terminal streams of the one WebSocket;
 * the mockups' service shows previews. Either way the canvas rules are the same:
 *
 * - Closing a window disposes its binding and never ends the session (D178): the session keeps running,
 *   detached, and can be reopened from the sidebar or the palette.
 * - A split asks the service to open a new shell on the same host (no prompt); the model it returns is shown at
 *   once, and its binding connects in the background, so a split never waits for the network.
 * - A window outside the live level of detail, on another view or off screen is told `setVisible(false)`; the
 *   service then stops its live bytes (D183: hidden windows get a "changed" marker, a snapshot when shown).
 */
import type { HostPlatform } from "../../../../../packages/ui/src/host-icons";
import type { ViewId, WindowModel } from "../model/types";
import type { RefusalAction } from "../../terminal-refusal";

/**
 * What the window's connection indicator needs beyond "connected or not" (#212). Times are `performance.now()` values so
 * a repaint can tell a moment that just happened from one that is over.
 */
export interface LinkInfo {
  /** The window has been attached at least once, so a lost link is "reconnecting" rather than the first "connecting". */
  readonly everConnected: boolean;
  /** When the link came back after being lost (undefined: it did not, or not since the last loss). */
  readonly resumedAt: number | undefined;
  /** When the screen came back rebuilt from the latest state, so some scrollback may be approximate. */
  readonly approximateAt: number | undefined;
  /** The replayed screen may no longer match the program's own (D309): shown as an icon in the machine pill until fresh output arrives. */
  readonly staleScreen: boolean;
  /** Keys typed while the link could not carry them, kept to be sent. Only a count; what was typed is never exposed. */
  readonly heldKeys: number;
}

/**
 * One terminal window's live link to its session, made by `SessionService.bind`. The window calls `mount` once, then drives visibility,
 * focus and size through the other members. Optional members are offered only by bindings that can do them.
 */
export interface SessionBinding {
  /** Runtime attachment readiness; surviving inventory alone does not prove typing reaches the shim. */
  readonly connected?: boolean;
  /** The finer state of the link, for the window's connection indicator. */
  readonly link?: LinkInfo;
  /** Puts the window's content (a live renderer, or a preview) into the card body. Called once. */
  mount(body: HTMLElement): void;
  /** Input focus: the next key goes to this session. */
  focus(): void;
  /** The window became the active one (or stopped being it). */
  setActive(active: boolean): void;
  /** The window is on screen and live (true), or hidden, thumbnailed or far away (false). */
  setVisible(visible: boolean): void;
  /**
   * Shows the session `model.sessionId` names in this same binding, without tearing the renderer down (#128): the
   * last known screen of that session paints at once and the stream attaches; returns false when the binding cannot
   * (its terminal is not ready yet), and the caller then disposes it and binds a new one.
   */
  retarget?(model: WindowModel): boolean;
  /**
   * Starts a new shell on the same host in this binding, after its session ended (the ended state's one action).
   * The renderer stays; the new session's id arrives through `changed`, as for any new shell.
   */
  openNew?(): void;
  /**
   * Asks again in this same window, for the "Can't reach" strip's retry: a session it already has attaches afresh, and a window
   * with none opens one. Unlike `openNew` it never drops the session the window shows.
   */
  retry?(): void;
  /** Whether a vertical wheel of this sign is the window's terminal's to take (D275): scrollback to move, or a program on the screen. Absent: no. */
  wheelUse?(deltaY: number): boolean | undefined;
  /** The window's box changed; the renderer refits to the new cell grid. */
  refit(): void;
  /** The window closed. The session is not ended. */
  dispose(): void;
}

/** An admitted host or a denied host whose removal still needs a durable receipt. */
export interface HostEntry {
  id: string;
  name: string;
  /** The person's login on the host, for the pill. */
  user?: string;
  os?: HostPlatform;
  /** Raw OS string from the server when `os` is `"unknown"`, so palette rows can still name the OS (#628). */
  osLabel?: string;
  /** How the infraternal agent runs on this host: per-user (`rootless`) or system-wide (`rootful`) (#628). */
  mode?: "rootless" | "rootful";
  /** Unix timestamp (seconds) when this host enrollment was added on the server (#628). */
  addedAt?: number;
  /** Unix timestamp (seconds) when the server last recorded session activity on this host (#628). */
  lastSeen?: number;
  /** Last server-observed infraternal agent connectivity; offline hosts remain available in inventory. */
  online?: boolean;
  /** Pending denial stays visible; expired cleanup credentials can never deliver it. */
  state?: "pending" | "retired-unreachable";
  /**
   * `false` when the host is connected but its enrollment has no direct address for the server, so it links over HTTPS only and can never
   * open app windows until it is added again (#146, D349). Absent when it has the address, is offline, or did not say.
   */
  direct?: false;
  /**
   * A phone or tablet (#580). It takes part in the mesh and can be removed, but it never runs the infraternal agent, so it is never a place
   * for a terminal. The service keeps such entries out of {@link SessionService.hosts}; only {@link SessionService.devices} lists them.
   */
  device?: true;
  /** The host the server recorded as the agent running on the server itself (#901, Q10). */
  serverAgent?: true;
  /**
   * What this browser last learned about opening a private terminal on the host (#893, D422, D491): `not-yet` when it
   * can't serve private terminals yet (the server's own device always), `unverified` when this browser can't open
   * terminals on it yet. Absent when a terminal can open, is only waiting out a passing failure, or nothing is known.
   * The Console list dims "New terminal" while it is set.
   */
  privatePath?: "not-yet" | "unverified";
}

/** What the canvas asks of the sessions: bind a window to a session, make a model for a new shell, and list hosts. Implemented by the live service and by the mock. */
export interface SessionService {
  /** Binds a terminal window's model to its session (opening one when the model names none). */
  bind(model: WindowModel, env: { view: ViewId; /** Repaints readiness without persisting connection state in layouts. */ connectionChanged?(): void; /** Open the existing window-header session picker. */ showSessions?: (event?: MouseEvent) => void; /** The model gained something worth saving (a session id). */ changed(): void; /** The shell exited after its final output painted. */ exited?(status: number): void; /** The host refused to open a shell here; true when the window shows the reason itself (no toast then). */ refused?(message: string, action?: RefusalAction, calm?: boolean): boolean; /** The window has been connecting too long (the message says so), or is connected again (undefined). */ unreachable?(message: string | undefined): void }): SessionBinding;
  /** A model for a new shell on `host` (a split, a sidebar open, the palette). The shell starts when it is bound. */
  open(host: string, options?: { container?: string; from?: WindowModel; /** An existing session of the host to show (the sidebar, the palette, the manager). */ session?: string }): WindowModel;
  /** Hosts the person can open shells on. */
  hosts(): HostEntry[];
  /** The phones and tablets the person added: listed so each can be removed, and never offered as a place to open a shell. */
  devices?(): HostEntry[];
  /** Called when the set of hosts or sessions changes (a host appears, a session exits). */
  onChange(listener: () => void): () => void;
  /** The camera is moving at a small scale: terminals other than the active one hold their drawing until it rests (#121). Optional: test doubles draw nothing real. */
  freeze?(frozen: boolean): void;
}
