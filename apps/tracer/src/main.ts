/** Starts auth and the terminal, keeping the terminal bundle off the unauthenticated path. */
import { AuthError, checkStatus, checkSession, countDownToRetry, recoveryAuth, isApprovalName, type AuthSession, type AuthStatus } from "./auth";
import { readApprovalLink, type ApprovalKind, type ApprovalLink } from "./approval-link";
import { registerSignOut } from "./sign-out";
import { warmOfflineShell } from "./offline-cache";
import type { DrawingIdentity } from "./offline-drawing";
import { forgetAccountWork, sessionNotifications } from "./account-lifetime";
import { recordSignIn } from "./hints";
import type { FaultyTerminal } from "../../../packages/ui/src/faulty-terminal";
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
import { loadPhoneContext } from "./canvas/toolbar/phone-context-loader";
// Ghostty and its WASM are fetched only once an authenticated user reaches the terminal.
import type { TerminalClient } from "./terminal";
import { predictiveEchoEnabled } from "./host-echo-signal";

/** Scoped action links open a complete review document, including from an already open tab. */
const ACTION_APPROVAL_LINK = /^#(?:action-approval|people-request)=([A-Za-z0-9_-]{43})$/;
window.addEventListener("hashchange", () => {
  if (ACTION_APPROVAL_LINK.test(location.hash)) location.reload();
});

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
    /** The product-canvas mock exposes the first PTY for replay regression assertions. */
    __tracerProductTestDouble?: {
      isConnected: () => boolean;
      dropConnection: () => void;
      screenText: () => string;
      terminalLinks: () => readonly { target: string; openable: boolean }[];
      rendererMetrics: () => TerminalClient["rendererMetrics"] | undefined;
      currentView: () => string;
    };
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
let perfHud: { dispose(): void } | undefined;
let perfHudGeneration = 0;
let welcomeEffect: ReturnType<typeof glitchText> | undefined;
let welcomeTimer = 0;
let foregroundListenerInstalled = false;
let backdropTimer = 0;
/** Monotonic counter invalidating an in-flight on-demand backdrop load if sign-in finishes first. */
let backdropLoadGeneration = 0;

/** True only in builds made with INFRATERNAL_CLUSTERS_PREVIEW=1 (see build.ts); false removes the mockup from the bundle. */
declare const __CLUSTERS_PREVIEW__: boolean;

/**
 * Preview builds only: the frame meter and frame-drop recorder (issue #116) load after the first idle, so they add
 * nothing to the first screen's work or to the critical and deferred transfer budgets. `requestIdleCallback` has a
 * timeout, and Safari, which has none, falls back to a timer.
 */
function startPerfHud(bench: boolean): void {
  if (!__CLUSTERS_PREVIEW__) return;
  const generation = ++perfHudGeneration;
  const load = (): void => {
    if (generation !== perfHudGeneration) return;
    void onDemand(() => import("./perf-hud.on-demand")).then((mod) => {
      if (generation !== perfHudGeneration) return;
      perfHud = mod.mountPerfHud({ bench });
    }).catch((error: unknown) => { console.warn("frame meter failed to load", error); });
  };
  if (typeof requestIdleCallback === "function") requestIdleCallback(load, { timeout: 2000 });
  else window.setTimeout(load, 1200);
}

void start();

/** Boots the page: installs the shared input trackers, then runs sign-in and, once authenticated, loads the terminal. */
async function start(): Promise<void> {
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
  try {
    const statusRequest = checkStatus();
    startSessionProbe();
    const status = await statusRequest;
    installTooltips();
    await showAuthState(status, fontsReady);
  } catch (error: unknown) {
    await fontsReady;
    installTooltips();
    renderAuthFailure(error);
  }
}

/** Retry startup with fresh auth requests after a connection failure or cooldown. */
async function refreshAuth(): Promise<void> {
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
    await fontsReady;
    await showDeviceApprovalSuccess();
    return;
  }
  if (deviceApprovalLink && "code" in deviceApprovalLink) {
    const { code, kind } = deviceApprovalLink;
    const { listed } = deviceApprovalLink;
    if (!isApprovalName(code, listed)) {
      await fontsReady;
      await showDeviceApproval(kind, code, undefined, listed);
      return;
    }
    const session = status.setupRequired ? undefined : await (probe ?? checkSession());
    await fontsReady;
    if (session) {
      activeUserId = session.user_id;
      await showDeviceApproval(kind, code, undefined, listed);
    } else {
      renderAuth(status.setupRequired, "", status.setupTokenCommand);
    }
    return;
  }
  const session = status.setupRequired ? undefined : await (probe ?? checkSession());
  if (session) {
    activeUserId = session.user_id;
    // `showTerminal` awaits `loadFont` in parallel with its own chunks and styles, so it does not wait on `fontsReady` here.
    await showTerminal(session);
  } else {
    await fontsReady;
    renderAuth(status.setupRequired, "", status.setupTokenCommand);
  }
}

function sessionHostname(session: DrawingIdentity | undefined): string | undefined {
  if (!session) return undefined;
  const hostname = session.hostname;
  return typeof hostname === "string" && hostname.trim() ? hostname.trim() : undefined;
}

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
  renderUnavailable(retryAt === undefined ? safeMessage(error) : "Your layout will load when the connection is ready.", retryAt);
}

/**
 * Reuse the sign-in card for an unavailable layout. During a server cooldown the lede shows
 * when the page will retry. For other connection failures, the usual action lets the person retry.
 */
function renderUnavailable(message: string, retryAt?: number): void {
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
      loading(retry.querySelector<HTMLElement>(".busy-count")!, 400);
      void refreshAuth();
    }, { once: true });
    healPreview();
  }
  scheduleBackdrop();
}

/** The sign-in or first-run card; after a sign-in it opens the approval the page was reached for, if any. */
function renderAuth(
  setupRequired: boolean,
  message = "",
  setupTokenCommand = "infraternal server setup-token",
): void {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  mountOnboarding(app, setupRequired, message, (userId, firstSetup, welcomeName, instant) => {
    recordSignIn(userId);
    peerSessions.forget(userId);
    activeUserId = userId;
    if (deviceApprovalLink && "code" in deviceApprovalLink) {
      void showDeviceApproval(deviceApprovalLink.kind, deviceApprovalLink.code, undefined, deviceApprovalLink.listed);
      return;
    }
    if (firstSetup) showWelcome(welcomeName ?? "", instant);
    else void showTerminal(undefined, instant);
  }, setupTokenCommand);
  scheduleBackdrop();
}

/** Shows the request and requires a separate, user-initiated fresh passkey tap to approve it. */
async function showDeviceApproval(kind: ApprovalKind, code?: string, error?: string, listed?: boolean): Promise<void> {
  authLight();
  document.documentElement.removeAttribute("data-ui-font");
  try {
    const { mountDeviceApproval } = await onDemand(() => import("./device-approval.on-demand"));
    await mountDeviceApproval(app, kind, code ?? null, error, {
      onApproved: (approved) => { deviceApprovalComplete = approved; },
      // Leaving a pending request is not a decision: it stays unapproved until it expires, and the person lands in the app.
      onCancel: () => {
        deviceApprovalLink = undefined;
        deviceApprovalComplete = undefined;
        void showTerminal(undefined, true);
      },
    }, listed);
  } catch {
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
  const { link, cleaned } = readApprovalLink(location);
  if (cleaned === undefined) return link;
  try {
    history.replaceState(history.state, "", cleaned);
  } catch {
    return { error: "Couldn't clear this link from the address bar. Close this page and open the link again.", kind: link?.kind ?? "sign_in" };
  }
  return link;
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

function scheduleBackdrop(): void {
  if (backdrop || backdropTimer) return;
  // Keep WebGL shader compilation off the auth screenshot/first-paint path. The field
  // begins its 1.2 s intro reveal after 600 ms, while setup is still in progress.
  backdropTimer = window.setTimeout(() => {
    backdropTimer = 0;
    if (app.querySelector(".auth-screen")) startBackdrop();
  }, 600);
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
  const hostName = sessionHostname(identity);
  if (!hostName) {
    renderUnavailable("Could not read this server's name. Try again.");
    return;
  }
  warmOfflineShell();
  window.clearTimeout(welcomeTimer);
  welcomeEffect?.destroy();
  welcomeEffect = undefined;
  stopBackdrop(instant);
  // The app paints its own theme; the sign-in scheme lets go once the backdrop has faded out.
  window.setTimeout(() => { if (!app.querySelector(".auth-screen")) releaseAuthScheme(); }, instant ? 0 : 260);
  currentTerminal?.dispose();
  canvasPrototype?.dispose();
  canvasPrototype = undefined;
  productCanvas?.dispose();
  productCanvas = undefined;
  coreScreen?.dispose();
  performanceProbe?.dispose();
  perfHudGeneration++;
  perfHud?.dispose();
  perfHud = undefined;
  currentTerminal = undefined;
  coreScreen = undefined;
  performanceProbe = undefined;
  const query = new URLSearchParams(location.search);
  const uiFont = uiFontPreference(activeUserId);
  const mockMode = query.get("mock") === "1";
  // One combined preview (D160): `?proto=windows` is the canvas, and the add-host flow opens
  // on it. `?proto=addhost` is an alias that opens the same preview with the wizard open.
  const proto = query.get("proto");
  // Browser regressions can exercise the real product canvas over the test-double PTY.
  const productTestMode = __CLUSTERS_PREVIEW__ && mockMode && proto === "product";
  const canvasMode = __CLUSTERS_PREVIEW__ && mockMode && (proto === "windows" || proto === "addhost");
  // Concept mockup for views on one canvas (#89): it brings its own windows and no live terminal.
  const clustersMode = __CLUSTERS_PREVIEW__ && mockMode && proto === "clusters";
  const probeMode = query.get("probe") === "1";
  const predictiveEcho = predictiveEchoEnabled(query.get("predict"));
  const reviewLayout = productTestMode && query.get("reviewLayout") === "1";
  // The canvas is the product screen. The test double's plain page and the latency probe keep the single
  // terminal screen: the terminal specs and the probe drive that one terminal.
  const useCanvas = (!mockMode || productTestMode) && !probeMode;
  const scrollbackLimit = mockMode ? testScrollbackLimit(query.get("scrollback")) : undefined;
  let screen: import("./core-screen").CoreScreen | undefined;
  // Start every signed-in module, the terminal engine and the deferred canvas styles in parallel instead of chaining them (#573).
  const coreScreenPromise = import("./core-screen");
  const productCanvasPromise = useCanvas ? import("./canvas/product") : undefined;
  const phoneContextPromise = useCanvas || (clustersMode && query.get("contextbar") === "1") ? loadPhoneContext() : undefined;
  const terminalPromise = import("./terminal");
  void terminalPromise.then(({ TerminalClient }) => TerminalClient.warmEngine()).catch(() => undefined);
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
      ...(clustersMode || useCanvas ? { canvas: "clusters" as const } : canvasMode ? { canvas: "strip" as const } : {}),
      ...(phoneContextPromise ? { phoneContext: true } : {}),
      // The clusters canvas and the product canvas register their own "Add hosts" row with the wizard (canvas/addhost).
      addHostEntry: canvasMode,
      ...(clustersMode || useCanvas ? { settingsView: true } : {}),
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
  if ((clustersMode || canvasMode) && query.get("fps") !== "0") startPerfHud(query.get("fps") === "bench");
  if (clustersMode) {
    const { mountMockup } = await import("./canvas/mock");
    if (generation !== sessionGeneration) return;
    const scene = Number(query.get("scene"));
    const roleParam = query.get("role");
    let clusters: Awaited<ReturnType<typeof mountMockup>>;
    try {
      clusters = await mountMockup(screen, {
      ...(phoneContextPromise ? { phoneContext: phoneContextPromise } : {}),
      ...(scene ? { scene } : {}),
      ...(roleParam === "viewer" || roleParam === "operator" || roleParam === "new" || roleParam === "asha" ? { role: roleParam } : {}),
    });
    } catch (error: unknown) {
      if (generation !== sessionGeneration) return;
      console.error("clusters mockup failed", error); screen.dispose(); renderUnavailable(safeMessage(error)); return;
    }
    // The session ended while the mockup was mounting: endSession() had no handle to it yet, so close it here.
    if (generation !== sessionGeneration) { clusters.dispose(); return; }
    canvasPrototype = clusters;
    // The flow carries on: the live terminal opens into the build-01 window the mockup hosts it in.
  }
  if (canvasMode) {
    // Gated mockup (D162): the window canvas and the add-host flow on it, built against the
    // test double only. The canvas mounts first; the flow hangs its windows on the canvas.
    const { mountCanvas } = await import("./canvas/mock/windows-proto/canvas");
    const { mountAddHostPrototype } = await import("./add-host-prototype");
    if (generation !== sessionGeneration) return;
    const canvas = mountCanvas(screen, hostName);
    let addHost: { dispose(): void } | undefined;
    try { addHost = await mountAddHostPrototype(screen, canvas, query.get("empty") === "1", proto === "addhost" || query.get("wizard") === "1"); }
    catch (error: unknown) { canvas.dispose(); if (generation !== sessionGeneration) return; screen.dispose(); renderUnavailable(safeMessage(error)); return; }
    canvasPrototype = { dispose() { addHost?.dispose(); canvas.dispose(); } };
    // As above: a session that ended while the flow was mounting leaves nothing of it behind.
    if (generation !== sessionGeneration) { canvasPrototype.dispose(); canvasPrototype = undefined; return; }
  }
  if (useCanvas) {
    screen.setRecoveryPending(identity?.recovery_pending?.ready_at);
    try {
      const [{ mountProductCanvas }, phoneContext] = await Promise.all([productCanvasPromise!, phoneContextPromise]);
      const layoutReview = reviewLayout
        ? await import("./canvas/model/layout-review-double").then(({ createLayoutReviewDouble }) => createLayoutReviewDouble(
          activeUserId ?? "account", hostName, query.get("reviewSession") ?? "review-session", query.get("reviewWide") === "1",
        ))
        : undefined;
      if (generation !== sessionGeneration) return;
      const mounted = await mountProductCanvas(screen, {
        ...(phoneContext ? { phoneContext } : {}),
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
        ...(__CLUSTERS_PREVIEW__ && productTestMode && query.get("layout") !== "server" ? { previewStore: layoutReview?.store ?? new (await import("./canvas/model/store")).LocalCanvasStore(activeUserId ?? "account") } : {}),
        ...(productTestMode ? { onFirstClient: (client: TerminalClient) => {
          window.__tracerProductTestDouble = {
            isConnected: () => client.isConnected,
            dropConnection: () => client.forceDrop(),
            screenText: () => client.readScreenText(),
            terminalLinks: () => client.linksOnScreen(),
            rendererMetrics: () => client.rendererMetrics,
            currentView: () => (productCanvas as unknown as { canvas?: { cx?: { state?: { currentView?: string } } } } | undefined)
              ?.canvas?.cx?.state?.currentView ?? "",
          };
        } } : {}),
        onRecoveryPending: (readyAt) => { recoveryNoticeGeneration++; screen.setRecoveryPending(readyAt); },
        onRecoveryCompleted: (message) => { if (generation === sessionGeneration) endSession(message); },
      });
      if (generation !== sessionGeneration) { mounted.dispose(); return; }
      productCanvas = mounted;
      if (__CLUSTERS_PREVIEW__ && productTestMode && query.get("openInBrowser") === "1") {
        const fixtureMachines = ["studio-mac", "home-mini"];
        window.addEventListener("tracer:canvas-action", (event) => {
          const action = (event as CustomEvent<{ action: string }>).detail.action;
          const machine = fixtureMachines.find((name) => action === `proto:browser:${name}`);
          if (machine) screen.toast.show({ message: `Opened on ${machine}. Machine remembered for this site.` });
        }, { once: true });
        screen.showPalette(fixtureMachines.map((name) => ({
          group: "Open http://nas/ in Browser",
          glyph: "▣",
          label: name,
          hint: "Remember for this site",
          action: `proto:browser:${name}`,
        })));
      }
      if (layoutReview) window.__tracerLayoutReviewDouble = {
        revisions: layoutReview.revision,
        currentView: () => (productCanvas as unknown as { canvas?: { cx?: { state?: { currentView?: string }; views?: Map<string, unknown> } } } | undefined)?.canvas?.cx?.state?.currentView ?? "",
        viewIds: () => [...((productCanvas as unknown as { canvas?: { cx?: { views?: Map<string, unknown> } } } | undefined)?.canvas?.cx?.views?.keys() ?? [])],
        removeConsole: layoutReview.removeConsole,
        skipRevision: layoutReview.skipRevision,
      };
    } catch (error: unknown) {
      if (generation !== sessionGeneration) return;
      console.error("canvas failed to start", error);
      screen.dispose();
      renderUnavailable(safeMessage(error));
    }
    return;
  }
  if (probeMode) {
    // The latency probe is a measuring tool for `?probe=1` pages, so its code loads only for them and stays off the first-screen budget.
    const { PerformanceProbe } = await onDemand(() => import("./perf-probe.on-demand"));
    if (generation !== sessionGeneration) return;
    performanceProbe = new PerformanceProbe(screen.probePanel, probeCount(query.get("n")));
    window.__tracerPerformanceProbe = {
      trace: () => performanceProbe?.traceSamples() ?? [],
      scrollbackSummary: (prefix) => currentTerminal?.scrollbackSummary(prefix),
      human: {
        start: () => performanceProbe?.startHumanRecording(),
        stop: () => performanceProbe?.stopHumanRecording(),
        trace: () => performanceProbe?.humanTrace() ?? { keys: [], outputs: [], overlay: [], startColumn: 0, lastPaintedAt: 0, predictor: undefined },
        cursorColumn: () => performanceProbe?.cursorColumn() ?? 0,
        lastPaintedAt: () => performanceProbe?.lastPaintedAt() ?? 0,
      },
    };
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
      // The window canvas preview hosts this terminal in one of its windows. It takes the caret on open only while that window is
      // still the active one: a flow already open on another window (Add hosts) keeps its autofocused field, however fast the
      // terminal engine arrives (#651).
      ...(canvasMode ? { shouldFocusOnOpen: () => screen?.terminalHost.closest(".ui-window")?.hasAttribute("data-active") === true } : {}),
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
    if (canvasMode && mockMode && query.get("fixture") !== "none") void seedItalicFixture(client);
    performanceProbe?.bind(client);
    if (mockMode) {
      window.__tracerTestDouble = {
        isConnected: () => currentTerminal?.isConnected === true,
        dropConnection: () => currentTerminal?.forceDrop(),
        screenText: () => currentTerminal?.readScreenText() ?? "",
        graphemeText: () => currentTerminal?.readGraphemeText() ?? "",
        selectionText: () => currentTerminal?.readSelectionText() ?? "",
        injectInput: (data) => currentTerminal?.injectInput(data),
        seedPrompt: () => currentTerminal?.seedPromptForTest() ?? Promise.resolve(),
        writeText: (text) => currentTerminal?.writeTextForTest(text) ?? Promise.resolve(),
        setPredictiveEcho: (enabled) => currentTerminal?.setPredictiveEchoForTest(enabled),
        baselineScreenText: (bytes) => currentTerminal?.baselineScreenText(Uint8Array.from(bytes)) ?? Promise.resolve(""),
        predictiveEcho: () => currentTerminal?.predictiveEchoState,
        themeHistoryColors: () => currentTerminal?.readThemeHistoryColors() ?? { rows: 0, indexed: [], truecolor: [] },
        rendererMetrics: () => currentTerminal?.rendererMetrics,
        benchmarkFullRedraw: (iterations) => {
          if (!currentTerminal) return undefined;
          return (currentTerminal as unknown as { benchmarkFullRedraw: (count: number) => number[] }).benchmarkFullRedraw(iterations);
        },
        freezeCursorForTest: () => currentTerminal?.freezeCursorForTest(),
        cursorLayerState: () => currentTerminal?.cursorLayerState,
        benchmarkOutputAt10MBps: () => {
          if (!currentTerminal) return undefined;
          return (currentTerminal as unknown as {
            benchmarkOutputAt10MBps: () => Promise<{
              bytes: number;
              elapsedMs: number;
              writeCpuMs: number;
              p95FrameMs: number;
              maxFrameMs: number;
              wasmMemoryBytes: number;
            }>;
          }).benchmarkOutputAt10MBps();
        },
        trace: () => performanceProbe?.traceSamples() ?? [],
      };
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
  productCanvas?.dispose(); productCanvas = undefined;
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
  // The canvas mockup is monospace throughout (owner rule, docs/design/TASTE.md §2).
  const proto = new URLSearchParams(location.search).get("proto");
  if (proto === "windows" || proto === "addhost" || proto === "clusters") return "mono";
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

function probeCount(value: string | null): number {
  if (!value) return 500;
  const count = Number(value);
  return Number.isInteger(count) && count >= 1 && count <= 5_000 ? count : 500;
}

let recoveryNoticeGeneration = 0;
let canvasPrototype: { dispose(): void } | undefined;
/** The product canvas: Console on real sessions (a lazy chunk, loaded after sign-in). */
let productCanvas: { dispose(): void } | undefined;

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
  welcomeEffect?.destroy();
  welcomeEffect = undefined;
  window.clearTimeout(welcomeTimer);
  currentTerminal?.dispose();
  currentTerminal = undefined;
  canvasPrototype?.dispose();
  canvasPrototype = undefined;
  productCanvas?.dispose();
  productCanvas = undefined;
  performanceProbe?.dispose();
  performanceProbe = undefined;
  delete window.__tracerPerformanceProbe;
  perfHudGeneration++;
  perfHud?.dispose();
  perfHud = undefined;
  coreScreen?.dispose();
  coreScreen = undefined;
  delete window.__tracerTestDouble;
  activeUserId = undefined;
  renderAuth(false, message);
}
registerSignOut(() => endSession(), () => activeUserId, (value) => { if (coreScreen) coreScreen.stage.inert = value; }, (account) => peerSessions.forget(account), () => sessionGeneration);

async function checkForegroundSession(): Promise<void> {
  if (checkingResume || !activeUserId) return;
  checkingResume = true;
  const noticeGeneration = recoveryNoticeGeneration, generation = sessionGeneration, account = activeUserId;
  try {
    const session = await checkSession();
    if (generation !== sessionGeneration || account !== activeUserId) return;
    // A delayed HTTP snapshot must not overwrite a newer WebSocket state event.
    if (session && noticeGeneration === recoveryNoticeGeneration) coreScreen?.setRecoveryPending(session.recovery_pending?.ready_at);
    if (!session && previewProto()) { location.reload(); return; }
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

/**
 * Preview only: writes a prompt line and italic, bold and bold-italic output into the fresh mock
 * terminal, so every font in the picker can be judged on slanted text (a font without a real italic
 * is slanted by the browser, which is part of what the owner compares). `?fixture=none` skips it.
 */
async function seedItalicFixture(client: import("./terminal").TerminalClient): Promise<void> {
  for (let attempt = 0; attempt < 40 && !client.isConnected; attempt++) await new Promise((resolve) => setTimeout(resolve, 100));
  const text = [
    "infraternal-dev:~$ printf '\\e[3mitalic\\e[0m'",
    "\u001b[3mitalic: the quick brown fox jumps over the lazy dog\u001b[0m",
    "\u001b[1mbold\u001b[0m regular \u001b[1;3mbold italic\u001b[0m \u001b[3m0123456789 -> => != ===\u001b[0m",
    "",
    "infraternal-dev:~$ ",
  ].join("\r\n");
  try {
    await fetch("/__mock/text-output", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) });
  } catch { /* a resumed session or a closed socket: the fixture is a convenience, never an error */ }
}
