/** Starts auth and the terminal, keeping the terminal bundle off the unauthenticated path. */
import { AuthError, serverUnreachable, checkStatus, checkSession, countDownToRetry, recoveryAuth, isApprovalName, type AuthSession, type AuthStatus } from "./auth";
import { readApprovalLink, type ApprovalKind, type ApprovalLink } from "./approval-link";
import { leaveDeviceApproval, ownJoinLink, type OwnedJoinLink } from "./approval-screen";
import { JOIN_LINK_LIFETIME_MS, JOIN_LINK_REOPEN, discardJoinFragment, takeStrictJoinFragment } from "./join-link";
import { registerSignOut } from "./sign-out";
import { registerOfflineShell } from "./offline-cache";
import { offlineReason, offlineSentence } from "../../../packages/ui/src/offline-reason";
import { followPushLink, listenForPushTaps, takePushLink } from "./push-link";
import type { DrawingIdentity } from "./offline-drawing";
import { forgetAccountWork, sessionNotifications } from "./account-lifetime";
import { clearAccountStorage } from "./account-storage";
import { recordSignIn } from "./hints";
import type { FaultyTerminal } from "../../../packages/ui/src/faulty-terminal";
import { BACKDROP_START_MS } from "../../../packages/ui/src/backdrop-start";
import { glitchText } from "../../../packages/ui/src/glitch";
import { installTooltips } from "../../../packages/ui/src/tooltip";
import { installFocusRing } from "../../../packages/ui/src/focus-ring";
import { installInputSource } from "../../../packages/ui/src/input-source";
import { installAutoScrollbars } from "../../../packages/ui/src/scrollbars";
import { applyFontVars, loadFont } from "../../../packages/ui/src/fonts";
import { applyStoredUiSize } from "../../../packages/ui/src/ui-scale";
import { initialFont } from "./font-preference";
import { mountNativeSignIn, mountOnboarding } from "./onboarding";
import { BRAND_MARK } from "./auth-marks";
import { loading } from "../../../packages/ui/src/countup";
import { releaseAuthScheme, useAuthScheme } from "./auth-scheme";
import { recoveryUiEnabled } from "./recovery-ui";
import type { HumanTrace, PerformanceProbe, ProbeTraceSample } from "./perf-probe.on-demand";
import { onDemand } from "./on-demand";
import { deferredStylesReady } from "./deferred-styles";
import type { ProductShell } from "./canvas/product";
// Ghostty and its WASM are fetched only once an authenticated user reaches the terminal.
import type { TerminalClient } from "./terminal";
import { predictiveEchoEnabled } from "./host-echo-signal";

/** Scoped action links open a complete review document, including from an already open tab. */
const ACTION_APPROVAL_LINK = /^#(?:action-approval|people-request)=([A-Za-z0-9_-]{43})$/;
/**
 * A credential proxy grant link (D415). A tapped approval notification can lead here (#770), so a change to it reloads
 * the page the same way as an action link.
 */
const PROXY_GRANT_LINK = /^#proxy-grant=[A-Za-z0-9_-]{43}$/;
window.addEventListener("hashchange", () => {
  if (ACTION_APPROVAL_LINK.test(location.hash) || PROXY_GRANT_LINK.test(location.hash)) location.reload();
  // A join link that arrives while setup's last step is showing is that step's to take. Anywhere else nothing reads
  // one after load, so it is taken out of the address bar at once, its secret zeroed, rather than left in the bar, its
  // history and any screenshot (#801). This listener runs before the step's own, so it must not take one
  // the step is about to read.
  else if (!stopOwnDeviceStep) discardJoinFragment(location, history);
});
/** A tapped push notification's id (#770), read before sign-in and followed once the shell is up. */
let pendingPushTap = takePushLink();
// A tap while the app is open arrives from the service worker. On the signed-in shell it is followed at once; before
// sign-in (for example on the sign-in screen) it is kept and followed once the shell is up.
listenForPushTaps(() => productShell !== undefined, (id) => { pendingPushTap = id; });

declare global {
  interface Window {
    /** Per-key paint stage timestamps, exposed only on the explicit `?probe=1` measurement page. */
    __tracerPerformanceProbe?: {
      /** Returns content-free probe stage times for the current synthetic key run. */
      trace: () => ProbeTraceSample[];
      /** How much history the terminal holds, as counts (#569). */
      scrollbackSummary: (prefix: string) => { rows: number; printedRows: number; skippedMarkers: number; lastKeepMs: number; lastKeepBytes: number; unreadableRows: number } | undefined;
      /** The typing recorder for a driver that types like a person (see `PerformanceProbe.startHumanRecording`). */
      human: {
        start: () => void;
        stop: () => void;
        trace: () => HumanTrace;
        cursorColumn: () => number;
        lastPaintedAt: () => number;
      };
    };
    __tracerTestDouble?: {
      isConnected: () => boolean;
      dropConnection: () => void;
      screenText: () => string;
      graphemeText: () => string;
      selectionText: () => string;
      injectInput: (data: string) => void;
      seedPrompt: () => Promise<void>;
      writeText: (text: string) => Promise<void>;
      setPredictiveEcho: (enabled: boolean) => void;
      /** Flips the account's Ligatures switch for the page, as the Settings row does (J1854). */
      setLigatures: (enabled: boolean) => void;
      baselineScreenText: (bytes: number[]) => Promise<string>;
      predictiveEcho: () => import("./predictive-echo").PredictiveEchoState | undefined;
      themeHistoryColors: () => { rows: number; indexed: number[]; truecolor: number[] };
      rendererMetrics: () => {
        cols: number;
        rows: number;
        cellWidth: number;
        cellHeight: number;
        naturalCellWidth: number;
        configuredScrollback: number;
        cursorX: number;
        cursorY: number;
        renderCursorX: number;
        renderCursorY: number;
        renderCursorVisible: boolean;
        receivedSequence: string;
        outputSequence: string;
        scrollbackRows: number;
        viewportY: number;
        cursorVisible: boolean;
        fontSize: number;
        fontFamily: string;
        fontId: string;
        wasmMemoryBytes: number;
        themeColorsMs: number;
        themeRenderMs: number;
        synchronizedOutputHoldsPaint: boolean;
        synchronizedTimeoutReleasedAt: number;
        lastPaintedOutputAt: number;
        terminalColors?: { background: { r: number; g: number; b: number }; foreground: { r: number; g: number; b: number } };
      } | undefined;
      benchmarkFullRedraw: (iterations: number) => number[] | undefined;
      freezeCursorForTest: () => void;
      cursorLayerState: () => TerminalClient["cursorLayerState"] | undefined;
      benchmarkOutputAt10MBps: () => Promise<{
        bytes: number;
        elapsedMs: number;
        writeCpuMs: number;
        p95FrameMs: number;
        maxFrameMs: number;
        wasmMemoryBytes: number;
      }> | undefined;
      trace: () => ProbeTraceSample[];
    };
    /** The product-shell mock exposes the first PTY for replay regression assertions. */
    __tracerProductTestDouble?: {
      isConnected: () => boolean;
      dropConnection: () => void;
      screenText: () => string;
      terminalLinks: () => readonly { target: string; openable: boolean }[];
      rendererMetrics: () => TerminalClient["rendererMetrics"] | undefined;
    };
    /** The preview Secrets source's controls, for browser specs that lock or fail the vaults (secrets-preview.ts). */
    __tracerSecretsPreviewDouble?: import("./shell/sections/secrets-preview").SecretsPreviewDouble;
    /** Controlled shared-layout hooks for mock-browser break-it specs. */
    __tracerLayoutReviewDouble?: {
      revisions: () => { server: number; client: number };
      currentView: () => string;
      viewIds: () => string[];
      removeConsole: () => number;
      skipRevision: () => number;
    };
  }
}

const app = document.querySelector<HTMLElement>("#app") ?? missingMount();
let deviceApprovalLink: ApprovalLink = consumeDeviceApprovalLink();
/** Set once the server accepted an approval, so a resumed page shows its success screen again. */
let deviceApprovalComplete: import("./device-approval.on-demand").Approved | undefined;
type UiFont = "sans" | "mono";

/** UI font chosen for the signed-out authentication flow. */
const authUiFont = uiFontPreference();
document.documentElement.dataset.uiFont = authUiFont;

let activeUserId: string | undefined;
let checkingResume = false;
let currentTerminal: TerminalClient | undefined;
let coreScreen: import("./core-screen").CoreScreen | undefined;
let performanceProbe: PerformanceProbe | undefined;
let backdrop: FaultyTerminal | undefined;
let welcomeEffect: ReturnType<typeof glitchText> | undefined;
let welcomeTimer = 0;
let foregroundListenerInstalled = false;
let backdropTimer = 0;
/** Monotonic counter invalidating an in-flight on-demand backdrop load if sign-in finishes first. */
let backdropLoadGeneration = 0;

/** True only in builds made with INFRATERNAL_CLUSTERS_PREVIEW=1 (see build.ts); false removes the mockup from the bundle. */
declare const __CLUSTERS_PREVIEW__: boolean;

// Declared before `start()` runs: the module calls it at load, so anything it reads must already be initialised.
/** How long start-up waits for the server, in silence, before it shows the "Connecting" card (D102: no flash for short waits). */
const CONNECTING_AFTER_MS = 400;
/**
 * How long start-up waits for any answer before it says the server is not reachable (#769 F1). On a network that
 * accepts connections and never answers, the browser's own timeout is a minute or more; this says what is happening
 * long before that. The request keeps waiting behind the card, and the app opens by itself if the answer still comes.
 */
const UNREACHABLE_AFTER_MS = 3000;
/** Stops the start-up wait's two timeouts and its count-up; set while the first answer is outstanding. */
let startupWait: (() => void) | undefined;

void start();

/** Boots the page: installs the shared input trackers, then runs sign-in and, once authenticated, loads the terminal. */
async function start(): Promise<void> {
  // The public shell installs on the first visit, before sign-in, so the next start never waits on the network (#769).
  registerOfflineShell();
  // First, so its capture listeners run before any shortcut handler registered later (#427).
  installInputSource();
  installFocusRing();
  installAutoScrollbars();
  installForegroundListener();
  // The chosen font applies to the whole app, sign-in card included, before the first paint.
  // The default is already declared in CSS and preloaded; another font is fetched here.
  const font = initialFont();
  applyFontVars(font, document.documentElement);
  // The remembered UI size (#283) applies before the first paint too; 100 % (the default) changes nothing.
  applyStoredUiSize();
  const fontsReady = Promise.race([
    loadFont(font),
    new Promise<void>((resolve) => window.setTimeout(resolve, 800)),
  ]).catch(() => undefined);
  const nativeSignIn = /^#native-sign-in=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (nativeSignIn) {
    await fontsReady;
    installTooltips();
    authLight();
    mountNativeSignIn(app, nativeSignIn[1]!);
    scheduleBackdrop();
    return;
  }
  if (location.hash.startsWith("#invite=")) {
    try {
      const { mountInvitedPerson } = await onDemand(() => import("./onboarding-invite.on-demand"));
      await fontsReady;
      installTooltips();
      authLight();
      scheduleBackdrop();
      await mountInvitedPerson(app, location.hash.slice(8), (user) => {
        recordSignIn(user);
        peerSessions.forget(user);
        activeUserId = user;
        void showTerminal();
      });
    } catch (error: unknown) {
      renderAuthFailure(error);
    }
    return;
  }
  const actionLink = ACTION_APPROVAL_LINK.exec(location.hash);
  if (actionLink?.[1]) {
    const request = actionLink[1];
    history.replaceState(history.state, "", location.pathname + location.search);
    try {
      const { mountActionApproval } = await onDemand(() => import("./people-command.on-demand"));
      await fontsReady;
      installTooltips();
      authLight();
      scheduleBackdrop();
      await mountActionApproval(app, request);
    } catch (error: unknown) {
      renderAuthFailure(error);
    }
    return;
  }
  if (deviceApprovalLink && "error" in deviceApprovalLink) {
    delete window.__earlyAuth;
    await fontsReady;
    installTooltips();
    await showDeviceApproval(deviceApprovalLink.kind, undefined, deviceApprovalLink.error);
    return;
  }
  // A handoff from the server's old address (D478): the code leaves the address bar before any request, then is spent
  // once. Whatever happens, the normal start-up follows: a moved sign-in opens the app, anything else signs in.
  if (location.hash.startsWith("#move-handoff=")) {
    // index.html skips its early reads on a handoff link; drop any anyway, since they predate the handoff's cookie.
    delete window.__earlyAuth;
    const { takeHandoffCode, receiveHandoff } = await onDemand(() => import("./move-flow.on-demand"));
    const code = takeHandoffCode();
    if (code) await receiveHandoff(code);
  }
  try {
    const statusRequest = checkStatus();
    startSessionProbe();
    watchStartup(fontsReady);
    const status = await statusRequest;
    installTooltips();
    await showAuthState(status, fontsReady);
  } catch (error: unknown) {
    await fontsReady;
    installTooltips();
    renderAuthFailure(error);
  }
}

/**
 * Starts the start-up wait (#769 F1): the first screen never waits on the network to say something. With no answer
 * after {@link CONNECTING_AFTER_MS} it shows "Connecting" with the elapsed time, and after {@link UNREACHABLE_AFTER_MS}
 * the offline card with the sentence for the case (no network, or the server not reachable). Whatever screen the
 * answer leads to replaces either card. What wakes up: two one-shot timeouts and, while "Connecting" shows, the shared
 * count-up's four updates a second; all of them stop at the first answer or once the offline card shows. "Try again"
 * uses it with `showConnecting` false: only the deadline, since its button already counts.
 * @param fontsReady resolves when the card may be drawn without a font swap
 * @param showConnecting false to skip the "Connecting" card and keep only the deadline
 * @param counting a count-up already shown (the "Try again" button's); it stops with the wait, so no interval or
 *   animation outlives the screen that showed it (zero idle timers rule, J1885 X1)
 */
function watchStartup(fontsReady: Promise<void>, showConnecting = true, counting?: ReturnType<typeof loading>): void {
  endStartupWait();
  let busy: ReturnType<typeof loading> | undefined = counting;
  const connecting = !showConnecting ? 0 : window.setTimeout(() => {
    void fontsReady.then(() => {
      if (startupWait !== stop) return;
      installTooltips();
      busy = renderConnecting();
    });
  }, CONNECTING_AFTER_MS);
  const unreachable = window.setTimeout(() => {
    if (startupWait !== stop) return;
    endStartupWait();
    installTooltips();
    renderOffline();
  }, UNREACHABLE_AFTER_MS);
  const stop = (): void => { window.clearTimeout(connecting); window.clearTimeout(unreachable); busy?.done(); };
  startupWait = stop;
}

/** Ends the start-up wait, if one is running: the first answer arrived, or a screen replaced the card. */
function endStartupWait(): void {
  const stop = startupWait;
  startupWait = undefined;
  stop?.();
}

/**
 * The quiet card shown while start-up waits for the server's first answer: the title and a count-up of the seconds waited.
 * The live region holds the word "Connecting", announced once; the count-up changes four times a second and is kept
 * out of it (`aria-live="off"`), as on the setup button.
 */
function renderConnecting(): ReturnType<typeof loading> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  app.innerHTML = `<section class="auth-screen" aria-label="Connecting"><section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="connecting-title">
    <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
    <div role="status"><h1 id="connecting-title">Connecting</h1>
    <p class="auth-lede"><span class="busy-count" aria-live="off" hidden></span></p></div></section></section>`;
  scheduleBackdrop();
  return loading(mustGet<HTMLElement>(".auth-lede .busy-count"), 0);
}

/**
 * The offline card for a start-up that cannot reach the server: the sentence says whether the device has no network
 * or the server does not answer (`packages/ui/src/offline-reason.ts`). It retries by itself when the device comes back
 * online; "Try again" retries now.
 */
function renderOffline(): void {
  renderUnavailable(offlineSentence(offlineReason()), undefined, true);
}

/**
 * Retry startup with fresh auth requests after a connection failure or cooldown.
 * @param counting the "Try again" button's count-up, if any; the wait stops it at the answer or the deadline
 */
async function refreshAuth(counting?: ReturnType<typeof loading>): Promise<void> {
  // The same deadline as start-up, without the "Connecting" card: the button already shows the wait (J1875 N2).
  watchStartup(Promise.resolve(), false, counting);
  try {
    await showAuthState(await checkStatus());
  } catch (error: unknown) {
    renderAuthFailure(error);
  }
}

/**
 * The session check that started together with the first-run check, if any (J1069).
 *
 * The two answers are independent, so asking for both at once saves a network round trip before the sign-in screen
 * or the terminal can appear. The check is asked for speculatively: when the server turns out to need first-run
 * setup its answer is never read, and a failure is dropped with it. It belongs to the first call of
 * {@link showAuthState} only; every later call (after setup, after a refresh) asks again.
 */
let sessionProbe: ReturnType<typeof checkSession> | undefined;

/** Starts the session check now, so the first {@link showAuthState} can use its answer. */
function startSessionProbe(): void {
  sessionProbe = checkSession();
  sessionProbe.catch(() => undefined);
}

/** Shows the screen for the server's first-run state: setup, sign-in, a device approval, or the terminal of a live session. */
async function showAuthState(status: AuthStatus, fontsReady?: Promise<void>): Promise<void> {
  // Taken here, before any early return, so a probe that was not needed can never answer a later call with a stale "signed out".
  const probe = sessionProbe;
  sessionProbe = undefined;
  if (deviceApprovalComplete) {
    endStartupWait();
    await fontsReady;
    await showDeviceApprovalSuccess();
    return;
  }
  // The server's old address (D478): during the move it only hands this browser over (M4); after the end it only
  // names the new address, also when the page was opened for an approval: no approval or sign-in happens there.
  // Its session probe was refused by the origin check, so it is not read.
  const move = status.move;
  if (move && ((move.here === "previous" && move.previous) || (move.here === "moved" && move.moved_to))) {
    endStartupWait();
    await fontsReady;
    authLight();
    const flow = await onDemand(() => import("./move-flow.on-demand"));
    if (move.here === "previous") void flow.mountHandoff(app, move.previous!, move.primary);
    else flow.mountMoved(app, move.moved_to!);
    scheduleBackdrop();
    return;
  }
  // During a move, on the new address: the old origin, so a sign-in card offers the old passkey (D478).
  const moveFrom = move?.state === "open" && move.here === "primary" ? move.previous ?? undefined : undefined;
  if (deviceApprovalLink && "code" in deviceApprovalLink) {
    // A host link's code travels with its owner, never alone: whatever ends the link while this waits (the deadline, the
    // page put away, a session reset) ends it for the showing below too (#801).
    const { code, kind, listed, owned } = deviceApprovalLink;
    if (!isApprovalName(code, listed)) {
      endStartupWait();
      await fontsReady;
      await showDeviceApproval(kind, code, undefined, listed, owned);
      return;
    }
    const session = status.setupRequired ? undefined : await (probe ?? checkSession());
    endStartupWait();
    await fontsReady;
    if (session) {
      activeUserId = session.user_id;
      // The passkey for the new address comes before the approval too (D478 M2), and the approval follows it.
      if (await requireMovePasskey(session, () => { void showDeviceApproval(kind, code, undefined, listed, owned); })) return;
      await showDeviceApproval(kind, code, undefined, listed, owned);
    } else {
      renderAuth(status.setupRequired, "", status.setupTokenCommand, moveFrom);
    }
    return;
  }
  const session = status.setupRequired ? undefined : await (probe ?? checkSession());
  endStartupWait();
  if (session) {
    activeUserId = session.user_id;
    // `showTerminal` awaits `loadFont` in parallel with its own chunks and styles, so it does not wait on `fontsReady` here.
    await showTerminal(session);
  } else {
    await fontsReady;
    renderAuth(status.setupRequired, "", status.setupTokenCommand, moveFrom);
  }
}

function sessionHostname(session: DrawingIdentity | undefined): string | undefined {
  if (!session) return undefined;
  const hostname = session.hostname;
  return typeof hostname === "string" && hostname.trim() ? hostname.trim() : undefined;
}

/** Rechecks visible sessions when the page comes back to the foreground. */
function installForegroundListener(): void {
  if (foregroundListenerInstalled) return;
  foregroundListenerInstalled = true;
  window.addEventListener("online", () => { void checkForegroundSession(); });
  let wasHidden = document.hidden;
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      wasHidden = true;
    } else if (wasHidden) {
      wasHidden = false;
      void checkForegroundSession();
    }
  });
}

/**
 * A mockup preview (`?mock=1&proto=...`) re-creates its mock session by loading the page again: the
 * test double hands the session cookie out on that load. After the double restarts, a tab that
 * was open lands here instead of on a dead "Could not reach the server".
 */
const previewProto = (): boolean => { if (!__CLUSTERS_PREVIEW__) return false; const q = new URLSearchParams(location.search); return q.get("mock") === "1" && !!q.get("proto"); };
let healTimer = 0;
function healPreview(): void {
  if (!previewProto()) return;
  window.clearInterval(healTimer);
  healTimer = window.setInterval(() => {
    void fetch("/health", { cache: "no-store" }).then((r) => { if (r.ok) location.reload(); }).catch(() => undefined);
  }, 2000);
}

/** Applies the sign-in scheme (light or dark); the backdrop follows later scheme changes live. */
const authLight = (): boolean => useAuthScheme((light) => backdrop?.setLight(light));

/** Discard a speculative session result when startup failed before consuming it. */
function renderAuthFailure(error: unknown): void {
  sessionProbe = undefined;
  const retryAt = error instanceof AuthError ? error.retryAt : undefined;
  if (retryAt === undefined && serverUnreachable(error)) { renderOffline(); return; }
  renderUnavailable(retryAt === undefined ? safeMessage(error) : "Your layout will load when the connection is ready.", retryAt);
}

/**
 * Reuse the sign-in card for an unavailable layout. During a server cooldown the lede shows
 * when the page will retry. For other connection failures, the usual action lets the person retry.
 * With `retryWhenOnline` the card also retries by itself on the browser's `online` event, once, while it is still shown.
 */
function renderUnavailable(message: string, retryAt?: number, retryWhenOnline = false): void {
  endStartupWait();
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  app.innerHTML = `<section class="auth-screen" aria-label="Server unavailable"><section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="unavailable-title">
    <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
    <h1 id="unavailable-title">Connect to load your layout</h1>
    <p id="status-error" class="auth-lede" role="${retryAt === undefined ? "alert" : "status"}"></p>
    ${retryAt === undefined ? '<button id="retry-status" class="auth-primary auth-login" type="button"><span>Try again</span><span class="busy-count" hidden></span></button>' : ""}</section></section>`;
  const lede = mustGet<HTMLElement>("#status-error");
  lede.textContent = message;
  if (retryAt !== undefined) {
    const countdown = document.createElement("span");
    countdown.setAttribute("role", "timer");
    lede.append(" ", countdown);
    countDownToRetry(countdown, retryAt, () => { void refreshAuth(); });
  } else {
    const retry = mustGet<HTMLButtonElement>("#retry-status");
    retry.addEventListener("click", () => {
      if (previewProto()) { location.reload(); return; }
      retry.disabled = true;
      void refreshAuth(loading(retry.querySelector<HTMLElement>(".busy-count")!, 400));
    }, { once: true });
    if (retryWhenOnline) {
      window.addEventListener("online", () => {
        if (retry.isConnected && !retry.disabled) retry.click();
      }, { once: true });
    }
    healPreview();
  }
  scheduleBackdrop();
}

/** The sign-in or first-run card; after a sign-in it opens the approval the page was reached for, if any. */
function renderAuth(
  setupRequired: boolean,
  message = "",
  setupTokenCommand = "infraternal server setup-token",
  /** During a move, on the new address: the old origin, so the card offers the old passkey (D478). */
  moveFrom?: string,
): void {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  mountOnboarding(app, setupRequired, message, (userId, firstSetup, welcomeName, instant) => {
    recordSignIn(userId);
    peerSessions.forget(userId);
    activeUserId = userId;
    if (deviceApprovalLink && "code" in deviceApprovalLink) {
      const { kind, code, listed, owned } = deviceApprovalLink;
      void approveAfterSignIn(() => { void showDeviceApproval(kind, code, undefined, listed, owned); });
      return;
    }
    if (firstSetup) void showDeviceConnectionsStep(welcomeName ?? "", instant === true);
    else void showTerminal(undefined, instant);
  }, setupTokenCommand, moveFrom);
  scheduleBackdrop();
}

/**
 * Opens the approval a sign-in was made for, after the passkey for the new address if a move needs one (D478 M2).
 * The sign-in's own answer does not say whether that passkey exists, so the session is read again first.
 * @param open draws the approval screen
 */
async function approveAfterSignIn(open: () => void): Promise<void> {
  let session: AuthSession | undefined;
  try {
    session = await checkSession();
  } catch (error: unknown) {
    renderAuthFailure(error);
    return;
  }
  if (session && await requireMovePasskey(session, open)) return;
  open();
}

/**
 * Shows the request and requires a separate, user-initiated fresh passkey tap to approve it.
 *
 * A host's join link comes as `owned`, its code and secret together (`approval-screen.ts`). The page forgets the link
 * here, so a later showing (a session that ended and signed in again) has nothing to reopen. The secret stays with its
 * owner through the wait for the screen's code and is taken only in the same task as the mount: a link that ended
 * meanwhile (deadline, page put away, session reset) draws no approval, because its code without its secret would reach
 * the server as a phone's request (#801). A showing whose session ended during that wait
 * draws nothing: sign-in owns the page.
 */
async function showDeviceApproval(kind: ApprovalKind, code?: string, error?: string, listed?: boolean, owned?: OwnedJoinLink): Promise<void> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  const generation = sessionGeneration;
  if (owned && deviceApprovalLink && "code" in deviceApprovalLink && deviceApprovalLink.owned === owned) deviceApprovalLink = undefined;
  let link: import("./device-approval.on-demand").JoinLinkSecret | undefined;
  try {
    const screen = await onDemand(() => import("./device-approval.on-demand"));
    if (generation !== sessionGeneration) {
      owned?.take()?.secret.fill(0);
      return;
    }
    if (owned) {
      const taken = owned.take();
      if (!taken) {
        // Never the code alone: the request is shown as over, or nothing when sign-in took the page.
        if (owned.ended === "session") return;
        const ended = owned.ended === "pagehide" ? JOIN_LINK_REOPEN : screen.approveFailureText("ended", "");
        await screen.mountDeviceApproval(app, kind, null, ended, { onApproved: () => undefined, onCancel: () => undefined });
        scheduleBackdrop();
        return;
      }
      // Without a session the secret is wiped here; the screen refuses a wiped secret before any request.
      if (!activeUserId) taken.secret.fill(0);
      link = taken;
    }
    await screen.mountDeviceApproval(app, kind, owned?.code ?? code ?? null, error, {
      onApproved: (approved) => { deviceApprovalComplete = approved; },
      // Leaving a pending request is not a decision: it stays unapproved until it expires, and the person lands in the app.
      onCancel: () => {
        deviceApprovalLink = undefined;
        deviceApprovalComplete = undefined;
        void showTerminal(undefined, true);
      },
    }, listed, link);
  } catch {
    link?.secret.fill(0);
    owned?.take()?.secret.fill(0);
    renderUnavailable("Could not load device sign-in. Check your connection and reopen the link.");
    return;
  }
  scheduleBackdrop();
}

/** The success screen of the approval this page just made, drawn again when the page resumes. */
async function showDeviceApprovalSuccess(): Promise<void> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  try {
    const { mountDeviceApprovalSuccess } = await onDemand(() => import("./device-approval.on-demand"));
    mountDeviceApprovalSuccess(app, deviceApprovalComplete);
  } catch {
    renderUnavailable("The device was approved. Return to the terminal to finish sign-in.");
    return;
  }
  scheduleBackdrop();
}

/**
 * Synchronously removes every approval code (query or fragment) from the address bar before `start` can issue any
 * request. A link that cannot be cleared is refused: a code left in the bar would sit in history and screenshots.
 */
function consumeDeviceApprovalLink(): ApprovalLink {
  // A host's join link carries its secret as `k` (contracts/join-link.md §3). It is parsed exactly, the secret kept only
  // as bytes, and the address replaced, all before any request. Only the exact older phone and waiting-list fragments
  // (`#join=<code>`, `#waiting=<entry>`) go to the older reader below; anything else that names an approval, encoded,
  // `?`-prefixed or not, is read strictly here and refused when it isn't an exact host link (#801).
  // The address is cleared on every strict path, by the same function setup's last step uses.
  const joinLink = takeStrictJoinFragment(location, history);
  if (joinLink) {
    if ("error" in joinLink) return { error: joinLink.error, kind: "join_machine" };
    const owned = ownJoinLink(joinLink.userCode, joinLink.secret, Date.now() + JOIN_LINK_LIFETIME_MS);
    const link = { code: owned.code, kind: "join_machine" as const, owned };
    // The secret lives from this read, not from the approval screen (#801), and only its owner holds
    // it (#801). Putting the page away, or the deadline, zeroes it and drops the whole pending link, code and
    // all, in the same task: a page restored from the back-forward cache then has nothing to reopen and says to open
    // the link again. A session that ends drops it with no sentence: sign-in owns the page.
    owned.onEnd((why) => {
      if (deviceApprovalLink !== link) return;
      if (why === "session") {
        deviceApprovalLink = undefined;
        return;
      }
      deviceApprovalLink = { error: JOIN_LINK_REOPEN, kind: "join_machine" };
      window.addEventListener("pageshow", (event) => {
        if (event.persisted && deviceApprovalLink && "error" in deviceApprovalLink && deviceApprovalLink.error === JOIN_LINK_REOPEN) {
          void showDeviceApproval("join_machine", undefined, JOIN_LINK_REOPEN);
        }
      }, { once: true });
    });
    return link;
  }
  const { link, cleaned } = readApprovalLink(location);
  if (cleaned === undefined) return link;
  try {
    history.replaceState(history.state, "", cleaned);
  } catch {
    return { error: "Couldn't clear this link from the address bar. Close this page and open the link again.", kind: link?.kind ?? "sign_in" };
  }
  return link;
}

/**
 * Stops the "Add your server's computer" card that is showing, if any: empties its field, forgets its deadline and
 * removes its window listeners, all at once. Set exactly while the card is mounted and listening (the card's `stopped`
 * hook clears it on every way out), which also makes it the mark of who owns a join link that arrives by hashchange:
 * the card while it is set, nobody (so it is discarded) otherwise.
 */
let stopOwnDeviceStep: (() => void) | undefined;

/**
 * Ends setup's last step synchronously, for `endSession` (#801). After this no pasted link stays in a
 * detached field, no `hashchange` or `pagehide` listener of the old card can start an approval over sign-in, and no
 * join link waits in the address bar for an event nobody will take. A
 * step still loading, or an approval it started, notices the new session generation and draws nothing.
 */
function leaveOwnDeviceStep(): void {
  // The card's `stopped` hook gives up ownership and discards a pending link (see showOwnDeviceStep).
  stopOwnDeviceStep?.();
  stopOwnDeviceStep = undefined;
  // The passkey step before it holds no link, but a ceremony it started must not go on to the next step either.
  stopDeviceConnectionsStep?.();
  stopDeviceConnectionsStep = undefined;
}

/**
 * How long setup waits for the server to say whether its device connections need the passkey (#1073). A stalled
 * answer must not leave the person on a disabled card: past this the card says so and offers "Try again".
 */
const STATUS_WAIT_MS = 5_000;
/** How long that answer may take before the card shows its "checking" view, so a quick answer never flashes it. */
const CHECKING_SHOWN_MS = 400;

/** Ends the "Set up device connections" card that is showing, if any; set exactly while it is mounted. */
let stopDeviceConnectionsStep: (() => void) | undefined;

/**
 * Setup's passkey step, "Set up device connections" (#1073, #1074): shown right after the genesis on every first-time
 * setup, before "Add your server's computer". The server can add no device until an administrator's passkey sets up
 * its device connections, and `server init` waits in the terminal to add the server's own computer, so the person
 * confirms here first and then goes back to the terminal (the next card says so). A server whose device connections
 * are already set up and unlocked, or that has none or can't say, skips the card: the next step and the terminal
 * handle that case on their own. "Not now" ends setup with the welcome.
 */
async function showDeviceConnectionsStep(displayName: string, instant: boolean): Promise<void> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  leaveOwnDeviceStep();
  // Like the next step, this one belongs to the session that drew it: every wait checks it is still that one (#801).
  const generation = sessionGeneration;
  const current = (): boolean => generation === sessionGeneration;
  // Setup's step row (#1105): a card that follows a step just finished draws that step's tick on. The passkey sheet
  // ended the ceremony, not a key press, so the tick moves.
  const next = (): void => { if (current()) void showOwnDeviceStep(displayName, true, undefined, { instant: false }); };
  // Whether the server has no device connections yet, so a refusal says "set up" rather than "unlock".
  let settingUp = false;
  let modules: [typeof import("./device-connections-step.on-demand"), typeof import("./canvas/authority/authority.on-demand"), typeof import("./canvas/authority/authority-run.on-demand"), typeof import("./canvas/authority/authority-service")];
  try {
    modules = await Promise.all([
      onDemand(() => import("./device-connections-step.on-demand")),
      onDemand(() => import("./canvas/authority/authority.on-demand")),
      onDemand(() => import("./canvas/authority/authority-run.on-demand")),
      onDemand(() => import("./canvas/authority/authority-service")),
    ] as const);
  } catch {
    // Without its code the card can't be drawn: it is an offer, not a gate. The terminal says what is missing if the
    // person presses Enter too early.
    if (current()) void showOwnDeviceStep(displayName, instant, undefined, { instant });
    return;
  }
  if (!current()) return;
  const [step, ceremony, run, service] = modules;
  // The first view drawn arrives from the recovery key, so that step's tick draws on; later views of the card don't.
  let arrival: import("./setup-steps").SetupArrival | undefined = { instant };
  // The card's life: false once it went on, ended setup, or the page stopped it, so a late answer draws nothing.
  let live = true;
  // Each question to the server; only the newest one's answer may draw.
  let attempt = 0;
  let stopCard: (() => void) | undefined;
  stopDeviceConnectionsStep = () => {
    live = false;
    stopCard?.();
  };
  const leave = (): void => {
    live = false;
    stopCard?.();
    stopDeviceConnectionsStep = undefined;
  };
  const hooks: import("./device-connections-step.on-demand").DeviceConnectionsStepHooks = {
    // The same ceremony and failure words as the palette row, Settings and the add-device card (authority-run).
    confirm: async () => {
      const result = await run.runUnlock({ unlockAuthority: ceremony.unlockAuthority } as import("./canvas/authority/authority-service").AuthorityService);
      return !result.ok && settingUp ? { ok: false, message: ceremony.inSetUpWords(result.message) } : result;
    },
    done: () => {
      leave();
      next();
    },
    finish: (instantWelcome) => {
      leave();
      if (current()) showWelcome(displayName, instantWelcome);
    },
    retry: () => {
      mount({ kind: "checking" });
      void check();
    },
  };
  const mount = (view: import("./device-connections-step.on-demand").DeviceConnectionsView): void => {
    stopCard?.();
    stopCard = step.mountDeviceConnectionsStep(app, hooks, view, arrival);
    arrival = undefined;
    scheduleBackdrop();
  };
  /**
   * Asks the server whether its device connections need the passkey, waiting at most STATUS_WAIT_MS. A slow answer
   * shows the card's "checking" view after CHECKING_SHOWN_MS, so a quick one never flashes it. Only a server that can
   * say its device connections are locked needs the card (not set up yet reads as locked). One that says it has none
   * (a `ServiceError`) skips it, as before; one that does not answer in time gets "Try again".
   */
  const check = async (): Promise<void> => {
    const mine = ++attempt;
    const slow = window.setTimeout(() => { if (live && mine === attempt && current()) mount({ kind: "checking" }); }, CHECKING_SHOWN_MS);
    let answer: import("./canvas/authority/authority-service").AuthorityStatus | "none" | "no-answer";
    try {
      answer = await ceremony.authorityStatus(AbortSignal.timeout(STATUS_WAIT_MS));
    } catch (error: unknown) {
      answer = error instanceof service.ServiceError ? "none" : "no-answer";
    }
    window.clearTimeout(slow);
    if (!live || mine !== attempt || !current()) return;
    if (answer === "no-answer") mount({ kind: "no-answer" });
    else if (answer === "none" || answer.locked === false) {
      leave();
      // The card was skipped, so step 5 counts as done: there was nothing to set up.
      void showOwnDeviceStep(displayName, instant, undefined, { instant });
    } else {
      settingUp = !answer.initialized;
      mount({ kind: "ready", initialized: answer.initialized });
    }
  };
  await check();
}

/**
 * Setup's last step, "Add your server's computer" (#901 G4, D512): shown after the genesis on every first-time setup,
 * before the welcome. It asks the server nothing; a link the person pastes or opens goes to the join-link approval
 * screen, whose ended and success states come back here. "Not now", or going on after the device joined, shows the
 * welcome. `notice` says why the card is drawn again. `arrival` is set when the card follows "Set up device connections"
 * (done, or skipped because there was nothing to set up), so the step row draws step 5's tick on (#1105).
 */
async function showOwnDeviceStep(displayName: string, instant: boolean, notice?: import("./own-device-step.on-demand").OwnDeviceNotice, arrival?: import("./setup-steps").SetupArrival): Promise<void> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  leaveOwnDeviceStep();
  // The step and everything it starts belong to the session that drew it (#801). Each wait below, and each
  // callback, checks the session is still that one before it draws, so a step chunk or approval screen that arrives
  // after sign-out or an account change never shows over sign-in.
  const generation = sessionGeneration;
  const current = (): boolean => generation === sessionGeneration;
  const welcome = (instantWelcome: boolean): void => {
    if (!current()) return;
    leaveOwnDeviceStep();
    showWelcome(displayName, instantWelcome);
  };
  let step: typeof import("./own-device-step.on-demand");
  try {
    step = await onDemand(() => import("./own-device-step.on-demand"));
  } catch {
    // The step is an offer, not a gate: without it the person still lands in the app and can approve the link later.
    if (current()) showWelcome(displayName, instant);
    return;
  }
  if (!current()) return;
  const again = (againNotice?: import("./own-device-step.on-demand").OwnDeviceNotice): void => {
    if (current()) void showOwnDeviceStep(displayName, true, againNotice);
  };
  const stop = step.mountOwnDeviceStep(app, {
    finish: welcome,
    // However the card stops, from inside (a hand-over, "Not now", the dead end for an address that can't be cleared)
    // or from the page, it no longer owns join links that arrive by hashchange, so the page's own listener discards
    // them again (#801). A link already in the address whose hashchange hasn't fired yet was the card's to
    // take; with the card gone its event would find no owner, so it is taken out now, in the same task (g4r5 P2-3).
    stopped: () => {
      if (stopOwnDeviceStep === stop) stopOwnDeviceStep = undefined;
      discardJoinFragment(location, history);
    },
    approve: (link) => {
      stopOwnDeviceStep = undefined;
      if (!current()) {
        link.secret.fill(0);
        return;
      }
      void (async () => {
        // The link is owned from here (approval-screen.ts) as on load: its life began when the step read it, and
        // putting the page away, the deadline or an ended session zeroes it while the approval screen's code loads
        // (#801). The screen takes it in the same task as its mount. Past the deadline or put away, the step
        // asks for a fresh link. A session that ended draws nothing, since sign-in owns the page then.
        const owned = ownJoinLink(link.code, link.secret, link.deadline);
        try {
          const { mountDeviceApproval } = await onDemand(() => import("./device-approval.on-demand"));
          const taken = owned.take();
          if (!taken) {
            if (owned.ended !== "session") again("expired");
            return;
          }
          if (!current()) {
            taken.secret.fill(0);
            return;
          }
          await mountDeviceApproval(app, "join_machine", link.code, undefined, {
            onApproved: () => undefined,
            // Back or Escape on the approval screen returns to this step; the request stays until it expires.
            onCancel: () => again(),
            onLinkEnded: () => again("expired"),
            errorsGoBack: true,
            ownDevice: true,
            showSuccess: (approved) => {
              if (!current()) return;
              // A device that was already enrolled and came back ("rejoined", #801 slice c) is a success too, with the
              // approval screen's own words for it.
              if (approved.kind === "join_machine") step.mountOwnDeviceAdded(app, approved.device, welcome, approved.rejoined === true);
              else welcome(true);
            },
          }, false, taken);
        } catch {
          owned.take()?.secret.fill(0);
          link.secret.fill(0);
          if (owned.ended !== "session") again();
        }
      })();
    },
  }, notice, arrival);
  stopOwnDeviceStep = stop;
  scheduleBackdrop();
}

function showWelcome(displayName: string, instant = false): void {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  window.clearTimeout(welcomeTimer);
  welcomeEffect?.destroy();
  app.innerHTML = `<section class="auth-screen auth-welcome" aria-live="polite"><div class="welcome-copy"><h1 id="welcome-title"></h1><p></p></div></section>`;
  const screen = mustGet<HTMLElement>(".auth-welcome");
  screen.toggleAttribute("data-no-motion", instant);
  mustGet<HTMLElement>(".welcome-copy p").textContent = `signed in as ${displayName}`;
  const title = mustGet<HTMLElement>("#welcome-title");
  if (instant) title.textContent = "Welcome to infraternal";
  else welcomeEffect = glitchText(title, "Welcome to infraternal", { speed: 0.5, settleAfter: 1600 });
  welcomeTimer = window.setTimeout(() => {
    welcomeEffect?.destroy();
    welcomeEffect = undefined;
    void showTerminal();
  }, 2600);
}

/** Loads and mounts the sign-in screen's WebGL backdrop on demand, cancelling if the auth screen closed in the meantime. */
function startBackdrop(): void {
  const generation = ++backdropLoadGeneration;
  void onDemand(() => import("./faulty-backdrop.on-demand")).then(({ mountFaultyTerminal }) => {
    if (generation !== backdropLoadGeneration || !app.querySelector(".auth-screen")) return;
    let canvas = document.querySelector<HTMLCanvasElement>("#faulty-field");
    if (!canvas) {
      canvas = document.createElement("canvas");
      canvas.id = "faulty-field";
      canvas.setAttribute("aria-hidden", "true");
      app.before(canvas);
    }
    canvas.style.opacity = "1";
    canvas.style.transition = "none";
    backdrop?.destroy();
    backdrop = mountFaultyTerminal(canvas, authLight());
  }).catch(() => undefined);
}

/**
 * Starts the sign-in backdrop BACKDROP_START_MS after an auth screen appears, once; does nothing when one is
 * running or already scheduled. The wait keeps WebGL shader compilation off the first paint, and the field's 1.2 s
 * intro reveal runs while the card is already readable.
 */
function scheduleBackdrop(): void {
  if (backdrop || backdropTimer) return;
  backdropTimer = window.setTimeout(() => {
    backdropTimer = 0;
    if (app.querySelector(".auth-screen")) startBackdrop();
  }, BACKDROP_START_MS);
}

/** Cancels any pending or active sign-in backdrop and fades out its canvas (immediately when `instant` is true). */
function stopBackdrop(instant = false): void {
  backdropLoadGeneration++;
  window.clearTimeout(backdropTimer);
  backdropTimer = 0;
  const canvas = document.querySelector<HTMLCanvasElement>("#faulty-field");
  if (!canvas) return;
  if (instant) {
    canvas.style.transition = "none";
    canvas.style.opacity = "0";
    backdrop?.destroy();
    backdrop = undefined;
    canvas.remove();
    return;
  }
  canvas.style.transition = "opacity 240ms ease-out";
  canvas.style.opacity = "0";
  const stopped = backdrop;
  backdrop = undefined;
  window.setTimeout(() => {
    stopped?.destroy();
    if (canvas === document.querySelector("#faulty-field")) canvas.remove();
  }, 260);
}

/**
 * Test double only: tells a spec how a terminal that finished opening after its session ended was dealt with. Its absence cannot
 * be observed any other way, so a spec waiting for "nothing happened" waits for this instead of sleeping. Sets
 * `data-late-terminal` on the root element to "cancelled" (nothing was built: the right outcome), "disposed" (a client was built
 * and closed at once: the backstop) or "failed". The product itself never reads it.
 */
function markLateTerminal(mockMode: boolean, how: "cancelled" | "disposed" | "failed"): void {
  if (mockMode) document.documentElement.dataset.lateTerminal = how;
}

/**
 * The required passkey for the server's new address (D478 M2). During a move, a person with no passkey for the new
 * address makes one before any other screen opens: the app, or an approval the page was opened for. The card has no
 * "Later" and no way around it; every screen that follows a sign-in goes through here.
 * @param identity the session just read; only a full session read carries `move_passkey`
 * @param next the screen to open once the passkey exists
 * @param current false when another screen was asked for while the card's code loaded, so the card is not drawn
 * @returns true when the card is shown (the caller stops), false when no passkey is needed
 */
async function requireMovePasskey(identity: DrawingIdentity | AuthSession, next: () => void, current: () => boolean = () => true): Promise<boolean> {
  const movePasskey = "move_passkey" in identity ? identity.move_passkey : undefined;
  if (!movePasskey) return false;
  authLight();
  const { mountMovePasskey } = await onDemand(() => import("./move-flow.on-demand"));
  if (!current()) return true;
  mountMovePasskey(app, identity.user_id, movePasskey.from, movePasskey.to, next);
  scheduleBackdrop();
  return true;
}

/** Opens the terminal screen for the signed-in person, reusing the startup snapshot, and publishes the test double in mock mode. */
async function showTerminal(knownSession?: DrawingIdentity, instant = false): Promise<void> {
  // Startup already authenticated this snapshot. Reuse it rather than adding
  // another network round trip; the socket still checks authority on connection.
  const generation = ++sessionGeneration;
  sessionStarted = performance.timeOrigin + performance.now();
  let identity: DrawingIdentity | AuthSession | undefined;
  try {
    identity = knownSession ?? await checkSession();
  } catch (error: unknown) {
    if (generation === sessionGeneration) renderAuthFailure(error);
    return;
  }
  if (generation !== sessionGeneration) return;
  // No session at all is a 401: the cookie is gone or no longer valid (another sign-in, a server restart). That sends the
  // person to sign-in, exactly as the background session check does; it is not a server whose name could not be read.
  if (!identity) { endSession("Your session ended. Sign in again to continue."); return; }
  if (await requireMovePasskey(identity, () => { void showTerminal(undefined, true); }, () => generation === sessionGeneration)) return;
  const hostName = sessionHostname(identity);
  if (!hostName) {
    renderUnavailable("Could not read this server's name. Try again.");
    return;
  }
  window.clearTimeout(welcomeTimer);
  welcomeEffect?.destroy();
  welcomeEffect = undefined;
  stopBackdrop(instant);
  // The app paints its own theme; the sign-in scheme lets go once the backdrop has faded out.
  window.setTimeout(() => { if (!app.querySelector(".auth-screen")) releaseAuthScheme(); }, instant ? 0 : 260);
  currentTerminal?.dispose();
  canvasPrototype?.dispose();
  canvasPrototype = undefined;
  productShell?.dispose();
  productShell = undefined;
  coreScreen?.dispose();
  performanceProbe?.dispose();
  currentTerminal = undefined;
  coreScreen = undefined;
  performanceProbe = undefined;
  const query = new URLSearchParams(location.search);
  const uiFont = uiFontPreference(activeUserId);
  // The test double's page and the latency probe open a terminal over the server's `/v1/ws`, which D422 rules out for a
  // real terminal: they exist only in preview and test builds (INFRATERNAL_CLUSTERS_PREVIEW=1). A production build ignores
  // both queries and always starts the shell, whose terminals run privately (#893, D491).
  const mockMode = __CLUSTERS_PREVIEW__ && query.get("mock") === "1";
  // Browser regressions can exercise the real product screen over the test-double PTY.
  const proto = query.get("proto");
  const productTestMode = __CLUSTERS_PREVIEW__ && mockMode && proto === "product";
  const probeMode = __CLUSTERS_PREVIEW__ && query.get("probe") === "1";
  const predictiveEcho = predictiveEchoEnabled(query.get("predict"));
  // The app shell is the product screen. The test double's plain page and the latency probe keep the single
  // terminal screen: the terminal specs and the probe drive that one terminal.
  const useShell = (!mockMode || productTestMode) && !probeMode;
  if (shellAccount && shellAccount !== identity.user_id) clearShellRoute();
  shellAccount = useShell ? identity.user_id : undefined;
  const scrollbackLimit = mockMode ? testScrollbackLimit(query.get("scrollback")) : undefined;
  let screen: import("./core-screen").CoreScreen | undefined;
  // Start every signed-in module, the terminal's code and the deferred canvas styles in parallel instead of chaining them (#573).
  const coreScreenPromise = import("./core-screen");
  const productShellPromise = useShell ? import("./canvas/product") : undefined;
  const terminalPromise = import("./terminal");
  // The preview build's invented sources start with the rest too; awaited one after the other inside the shell's options
  // below, they added two round trips before the shell could start (#580). A production build drops both branches.
  const previewSourcesPromise = __CLUSTERS_PREVIEW__ && useShell && productTestMode
    ? Promise.all([import("./shell/sections/secrets-preview"), import("./shell/sections/records-preview")]) : undefined;
  const previewStorePromise = __CLUSTERS_PREVIEW__ && useShell && productTestMode && query.get("layout") !== "server"
    ? import("./canvas/model/store") : undefined;
  previewSourcesPromise?.catch(() => undefined);
  // Preview build only: `&setup=finishing|host-silent|stopped|unfinished|finish` shows the unfinished-setup line in that phase (#801 U5, P2-B, P3-2).
  if (__CLUSTERS_PREVIEW__ && productTestMode && query.has("setup")) {
    void import("./roster-setup").then((setup) => setup.previewRosterSetup(query.get("setup"))).catch(() => undefined);
  }
  previewStorePromise?.catch(() => undefined);
  // The single terminal screen shows a terminal at once, so its engine compiles alongside the rest. The shell often opens on
  // a screen with no terminal (Settings, Mesh); there the first terminal loads the engine itself (TerminalClient.prepareResources),
  // so a session that never opens one never holds the compiled engine, about 5 MB of the page's memory (#879).
  if (!useShell) void terminalPromise.then(({ TerminalClient }) => TerminalClient.warmEngine()).catch(() => undefined);
  const font = initialFont(activeUserId);
  const fontPromise = loadFont(font);
  const sansPromise = uiFont === "sans" ? document.fonts.load('450 14px "Geist Sans"') : Promise.resolve();
  const stylesPromise = deferredStylesReady();
  try {
    const [{ mountCoreScreen }] = await Promise.all([coreScreenPromise, fontPromise, sansPromise, stylesPromise]);
    // The screen mounts after both its terminal face and its page face are ready. They are separate account choices: a sans page must
    // still load the selected terminal font, and a mono page must not make the terminal inherit a page-only font preview.
    applyFontVars(font, document.documentElement);
    if (generation !== sessionGeneration) return;
    // The controller stores the account face in the canvas look; `?ui=` overrides this page only and never enters that look.
    document.documentElement.dataset.uiFont = uiFont;
    screen = mountCoreScreen(app, { hostName, mockMode, probeMode,
      ...(activeUserId ? { accountId: activeUserId } : {}),
      ...(useShell ? { canvas: "clusters" as const, settingsView: true } : {}),
      ...(identity?.display_name ? { displayName: identity.display_name } : {}),
      ...(identity?.username ? { username: identity.username } : {}),
      ...(query.get("footer") === "b" ? { footerVariant: "b" as const } : {}),
      ...(recoveryUiEnabled() ? {
        onRecovery: () => { void showRecovery(); },
        onCancelRecovery: async () => { await recoveryAuth.post("recovery-cancel", {}); await checkForegroundSession(); },
      } : {}),
    });
  } catch (error: unknown) {
    screen?.dispose();
    // A font that fails after the person has signed out (here or in another tab) must not replace the sign-in screen.
    if (generation !== sessionGeneration) return;
    renderUnavailable(safeMessage(error));
    return;
  }
  coreScreen = screen;
  if (useShell) {
    screen.setRecoveryPending(identity?.recovery_pending?.ready_at);
    try {
      const { mountProductShell, exposeProductTerminal } = await productShellPromise!;
      if (generation !== sessionGeneration) return;
      const mounted = await mountProductShell(screen, {
        host: { name: hostName },
        accountId: activeUserId ?? "account",
        ...(identity.people_admin !== undefined ? { peopleAdmin: identity.people_admin } : {}),
        ...(identity && "session_incarnation" in identity && identity.session_incarnation ? { sessionIncarnation: identity.session_incarnation } : {}),
        predictiveEcho,
        isCurrent: () => generation === sessionGeneration,
        onSessionCheck: () => { void checkForegroundSession(); },
        onSessionRevoked: (work) => {
          if (generation !== sessionGeneration) return;
          // Receipt-confirmed edits are committed and come back on sign-in; never call them lost.
          endSession(work === "unsent"
            ? "Not saved. Changes waiting to save were lost. Sign in again to continue."
            : work === "unconfirmed"
              ? "Your sign-in changed. Your last changes may not have saved. Sign in again to check."
              : "Your sign-in changed. Sign in again to continue.");
        },
        ...(identity?.username ? { person: { name: identity.display_name ?? "", username: identity.username } } : {}),
        // Reload/reconnect regressions can select the real server store while retaining preview-only probes.
        // The preview build has invented vaults to try the Secrets section with; a production build that carries the vault
        // module gets the real source in canvas/product.ts (#830), and any other build has no Secrets section.
        ...(__CLUSTERS_PREVIEW__ && previewSourcesPromise ? await (async () => {
          const [vaults, records] = await previewSourcesPromise;
          const secrets = vaults.createPreviewVaultSource();
          // A sign-out while the preview code loaded has already removed the double: this older session must not put it back.
          if (generation === sessionGeneration) window.__tracerSecretsPreviewDouble = secrets.double;
          return { secrets, publish: records.createPreviewPublishSource(), containers: records.createPreviewContainerSource() };
        })() : {}),
        ...(__CLUSTERS_PREVIEW__ && previewStorePromise ? { previewStore: new (await previewStorePromise).LocalCanvasStore(activeUserId ?? "account") } : {}),
        ...(productTestMode ? { onFirstClient: (client: TerminalClient) => {
          if (generation === sessionGeneration) exposeProductTerminal(client);
        } } : {}),
        onRecoveryPending: (readyAt) => { recoveryNoticeGeneration++; screen.setRecoveryPending(readyAt); },
        onRecoveryCompleted: (message) => { if (generation === sessionGeneration) endSession(message); },
      });
      if (generation !== sessionGeneration) { mounted.dispose(); return; }
      productShell = mounted;
      if (pendingPushTap) { followPushLink(pendingPushTap); pendingPushTap = undefined; }
    } catch (error: unknown) {
      if (generation !== sessionGeneration) return;
      console.error("the app shell failed to start", error);
      screen.dispose();
      renderUnavailable(safeMessage(error));
    }
    return;
  }
  // Only the preview build's test-double page and probe get here; a production build has dropped everything below (#893).
  if (!__CLUSTERS_PREVIEW__) return;
  if (probeMode) {
    // The latency probe is a measuring tool for `?probe=1` pages, so its code loads only for them and stays off the first-screen budget.
    const { mountPerformanceProbe } = await onDemand(() => import("./perf-probe.on-demand"));
    if (generation !== sessionGeneration) return;
    performanceProbe = mountPerformanceProbe(screen.probePanel, query.get("n"), () => currentTerminal);
  }
  const probeHooks = performanceProbe?.hooks();
  // Session continuity across reloads (integration, #34): the tab remembers its
  // public session id so a reload reattaches to the same terminal.
  screen.setRecoveryPending(identity?.recovery_pending?.ready_at);
  const initialSessionId = query.get("session") ?? undefined;
  const hooks = {
    ...probeHooks,
    onSessionCreated: (sessionId: string): void => {
      // Public session ids are scoped to the authenticated owner, not input
      // writers. The server still authorizes every attachment [50]. No pending
      // keystrokes or bearer resume credentials enter tab storage or the URL.
      const url = new URL(location.href);
      url.searchParams.set("session", sessionId);
      history.replaceState(null, "", url);
    },
    onAttached: (resumed: boolean, terminal: import("./terminal").TerminalClient) => {
      screen.setConnection(true);
      probeHooks?.onAttached?.(resumed, terminal);
    },
    onDisconnected: (forced: boolean) => {
      screen.setConnection(false);
      probeHooks?.onDisconnected?.(forced);
    },
  };
  try {
    const { TerminalClient } = await terminalPromise;
    const client = await TerminalClient.open({
      host: screen.terminalHost,
      screen: screen.stage,
      status: screen.status,
      theme: screen.theme(),
      font: screen.font(),
      hooks,
      predictiveEcho,
      onRoundTrip: (milliseconds) => screen?.setRoundTrip(milliseconds),
      onConnectionChange: (connected) => screen?.setConnection(connected),
      onScroll: (scrolled) => screen?.setScrolled(scrolled),
      onInputActivity: () => screen?.onInputActivity(),
      onRecoveryPending: (readyAt) => { recoveryNoticeGeneration++; screen?.setRecoveryPending(readyAt); },
      onRecoveryCompleted: (message) => { if (generation === sessionGeneration) endSession(message); },
      // Nothing is constructed, and so no connection opened, for a session that has already ended (sign-out while loading).
      isCurrent: () => generation === sessionGeneration,
      traceMockServer: probeMode && mockMode,
      ...(scrollbackLimit === undefined ? {} : { scrollbackLimit }),
      ...(initialSessionId ? { initialSessionId } : {}),
    });
    // Backstop for a session that ended during the last step of the open, after `isCurrent` was asked: endSession() could not
    // dispose a client it did not have yet, so a late one is closed here instead of being kept, bound to a dead screen and
    // left connected to the host after sign-out.
    if (generation !== sessionGeneration) { client.dispose(); markLateTerminal(mockMode, "disposed"); return; }
    currentTerminal = client;
    screen.bindTerminal(client);
    performanceProbe?.bind(client);
    if (mockMode) {
      const { exposeTerminalFixture } = await onDemand(() => import("./terminal-fixture.on-demand"));
      if (generation !== sessionGeneration) return;
      exposeTerminalFixture(() => currentTerminal, () => performanceProbe?.traceSamples() ?? []);
    }
  } catch (error: unknown) {
    // A terminal that was cancelled, or that failed after the session ended, has nothing to tell the person on the sign-in screen.
    if (generation !== sessionGeneration) { markLateTerminal(mockMode, error instanceof Error && error.name === "TerminalOpenCancelled" ? "cancelled" : "failed"); return; }
    const status = document.querySelector<HTMLElement>("#connection-status");
    if (status) status.textContent = safeMessage(error);
  }
}

/** Opens same-device recovery without revoking the live cookie that authorizes D113. */
async function showRecovery(): Promise<void> {
  if (!recoveryUiEnabled()) return;
  const { mountRecovery } = await import("./recovery");
  currentTerminal?.dispose(); currentTerminal = undefined;
  productShell?.dispose(); productShell = undefined;
  clearShellRoute();
  coreScreen?.dispose(); coreScreen = undefined;
  performanceProbe?.dispose(); performanceProbe = undefined;
  delete window.__tracerPerformanceProbe;
  delete window.__tracerTestDouble;
  document.documentElement.removeAttribute("data-ui-font");
  mountRecovery(app, () => { void showTerminal(); }, (userId, _, displayName, instant) => {
    peerSessions.forget(userId);
    activeUserId = userId;
    recordSignIn(userId);
    showWelcome(displayName ?? "", instant);
  });
  scheduleBackdrop();
}

/** Reads the page-only preview first, then the existing account cache so the signed-in canvas can paint immediately. */
function uiFontPreference(accountId?: string): UiFont {
  const requested = new URLSearchParams(location.search).get("ui");
  if (requested === "sans" || requested === "mono") return requested;
  if (accountId) {
    try {
      const raw = localStorage.getItem(`tracer.look.account.${encodeURIComponent(accountId)}`);
      if (raw !== null) {
        const cached = JSON.parse(raw) as { uiFont?: unknown };
        if (cached.uiFont === "sans" || cached.uiFont === "mono") return cached.uiFont;
      }
    } catch { /* Storage can be unavailable before the canvas has mounted. */ }
  }
  return "mono";
}

function testScrollbackLimit(value: string | null): number | undefined {
  if (value === null) return undefined;
  const limit = Number(value);
  return Number.isInteger(limit) && limit >= 0 && limit <= 64_000_000 ? limit : undefined;
}

let recoveryNoticeGeneration = 0;
let canvasPrototype: { dispose(): void } | undefined;
/** The product canvas: Console on real sessions (a lazy chunk, loaded after sign-in). */
let productShell: ProductShell | undefined;
/** The account owns the route from the start of shell loading, even before the mount is available. */
let shellAccount: string | undefined;

/** Releases the outgoing shell's current address and history cursor without adding a history entry. */
function clearShellRoute(): void {
  if (!shellAccount) return;
  shellAccount = undefined;
  if (location.hash.startsWith("#/")) history.replaceState(null, "", location.pathname + location.search);
}

/**
 * Lets go of the signed-in app and shows the sign-in screen: the terminals' connections, the canvas (with its inbox
 * and overlays), the core screen, the frame meter and the test double's handle. Used when the server says the session
 * is gone and when the person signs out (sign-out.ts). Local preferences stay; sign-out
 * removes the account's stored data afterwards (sign-out.ts).
 */
let sessionGeneration = 0;
let sessionStarted = 0;
const peerSessions = sessionNotifications((account, before) => {
  if (activeUserId === account && sessionStarted <= before) endSession("Your session ended. Sign in again to reconnect.");
});
/**
 * Ends the signed-in interface after logout or an expired account session. Disposes session-owned terminals, canvases,
 * screens and probes before showing sign-in so callbacks from the old session cannot update the new one.
 */
function endSession(message = ""): void {
  sessionGeneration++; forgetAccountWork(activeUserId);
  // A join-link approval belongs to the session that opened it: it ends with its secret wiped, and a host link not yet
  // shown is dropped, so signing in again never reopens its code without the secret (#801).
  leaveDeviceApproval();
  leaveOwnDeviceStep();
  if (deviceApprovalLink && "code" in deviceApprovalLink && deviceApprovalLink.owned) deviceApprovalLink = undefined;
  welcomeEffect?.destroy();
  welcomeEffect = undefined;
  window.clearTimeout(welcomeTimer);
  currentTerminal?.dispose();
  currentTerminal = undefined;
  canvasPrototype?.dispose();
  canvasPrototype = undefined;
  productShell?.dispose();
  productShell = undefined;
  clearShellRoute();
  performanceProbe?.dispose();
  performanceProbe = undefined;
  delete window.__tracerPerformanceProbe;
  coreScreen?.dispose();
  coreScreen = undefined;
  delete window.__tracerTestDouble;
  delete window.__tracerProductTestDouble;
  delete window.__tracerSecretsPreviewDouble;
  delete window.__tracerLayoutReviewDouble;
  activeUserId = undefined;
  renderAuth(false, message);
}
registerSignOut(() => endSession(), () => activeUserId, (value) => { if (coreScreen) coreScreen.stage.inert = value; }, (account) => peerSessions.forget(account), () => sessionGeneration);

/** Revalidates the visible account before retaining any signed-in surface. */
async function checkForegroundSession(): Promise<void> {
  if (checkingResume || !activeUserId) return;
  checkingResume = true;
  const noticeGeneration = recoveryNoticeGeneration, generation = sessionGeneration, account = activeUserId;
  try {
    const session = await checkSession();
    if (generation !== sessionGeneration || account !== activeUserId) return;
    if (session && session.user_id !== account) {
      endSession("Your sign-in changed. Sign in again to continue.");
      clearAccountStorage(account);
      return;
    }
    // A delayed HTTP snapshot must not overwrite a newer WebSocket state event.
    if (session && noticeGeneration === recoveryNoticeGeneration) coreScreen?.setRecoveryPending(session.recovery_pending?.ready_at);
    if (!session && !shellAccount && previewProto()) { location.reload(); return; }
    if (!session) endSession("Your session ended. Sign in again to reconnect.");
  } catch {
    // The session check is background housekeeping, not something the person asked for. When it
    // cannot complete (the server restarting, the link dropping, a proxy answering with a page)
    // nothing is said: the terminal's own reconnection shows state through the status icon, and
    // the next return to the tab checks again. Only a definite "no session" (401) changes the UI.
  } finally {
    checkingResume = false;
  }
}


/** Turns a sign-in or approval error into a safe, plain-language message for the user. */
function safeMessage(error: unknown): string {
  if (error instanceof DOMException && (error.name === "NotAllowedError" || error.name === "AbortError")) {
    return "Passkey prompt was cancelled or timed out. Try again.";
  }
  return error instanceof AuthError ? error.message : "Couldn't complete sign-in. Check your connection and try again.";
}

function mustGet<ElementType extends HTMLElement = HTMLElement>(selector: string): ElementType {
  const element = document.querySelector<ElementType>(selector);
  if (!element) throw new Error(`Required tracer element is missing: ${selector}`);
  return element;
}

function missingMount(): never {
  throw new Error("tracer mount point is missing");
}
