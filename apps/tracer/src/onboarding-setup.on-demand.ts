/**
 * The first-run setup wizard (token, name, passkey, recovery key): steps 1 to 4 of setup's six (#1105). It is shown once per server, so it loads on demand:
 * the sign-in card that every later visit needs stays in the first-screen chunk (D188, #247).
 *
 * The setup finishes only with the server's roster genesis (D26 amended 2026-12-12): until then the new account can
 * reach nothing but the setup routes, so after the recovery key the card stays up and its button carries the setup
 * line ("Finishing server setup…"; "Finish setup" once the quiet retries gave up, while the token is live). When the
 * token runs out first, the server keeps no account, and the card goes back to the token step and says so.
 */
import { recoveryWords } from "./recovery-words";
import { swapCard } from "./auth-motion";
import { AuthError, checkSetupToken, pressOwnerSetup, registerOwner, watchOwnerSetup } from "./auth";
import { safeAuthMessage, deviceName, validUsername } from "./onboarding";
import { createCopyCommand } from "../../../packages/ui/src/copy-command";
import { loading, type Loading } from "../../../packages/ui/src/countup";
import { renderSetupSteps, setupEyebrow } from "./setup-steps";
import { BRAND_MARK, KEY_MARK } from "./auth-marks";

/** The longest display name, in characters: the input's maxlength, the validation and the hint all read this. */
const DISPLAY_NAME_MAX = 64;
/** Shown under the username field from the start, so the rule is known before the first wrong key. */
const USERNAME_RULE = "Use 2–32 lowercase letters, digits, _ or -.";

/**
 * The wizard's four steps with their title and the sentence under it, in order. Setup goes on past them with two more
 * cards of its own (`setup-steps.ts`), so the step row and the "step N of 6" line count six.
 */
const SETUP_STEPS = [
  { title: "Make this server yours", lede: "Claim it with a one-time token from the server." },
  { title: "Who are you?", lede: "Your username labels your passkey and the audit log. Your display name is what the app shows." },
  { title: "Create your passkey", lede: "Sign in with Face ID, Touch ID or a security key. Only your devices can open your SSH keys." },
  { title: "Save your recovery key", lede: "If you ever lose your passkeys, these 24 words get you back in. Store them somewhere safe and offline." },
] as const;

/** Everything the wizard knows while it runs; values the user typed, progress, and the pending registration callbacks. */
interface SetupState {
  token: string;
  username: string;
  displayName: string;
  displayTouched: boolean;
  saved: boolean;
  busy: boolean;
  error: string;
  recoveryWords: string[];
  finishRegistration?: () => Promise<void>;
  completeRecovery?: () => void;
  /** Carries the final button's activation source across the awaited recovery callback. */
  instantCompletion?: boolean;
  /** The setup line while the card waits for the server's setup to finish (`watchOwnerSetup`); absent before and after. */
  setupLine?: { message: string; action?: string };
  /** Stops following the setup line. */
  stopSetupLine?: () => void;
}

/**
 * Draws the first-run setup wizard in `host`: paste the token, choose a name, create a passkey, save the recovery key.
 * Called through {@link loadSetup}, which fetches this module only when a server needs setup.
 * @param message text for the card's message line
 * @param setupTokenCommand the command that prints the token on the server
 * @param onAuthenticated called when the owner account exists and the browser is signed in; `firstSetup` is then true
 */
export function mountSetup(
  host: HTMLElement,
  message: string,
  setupTokenCommand: string,
  onAuthenticated: (userId: string, firstSetup: boolean, welcomeName?: string, instant?: boolean) => void,
): void {
  const state: SetupState = {
    token: "", username: "", displayName: "", displayTouched: false,
    saved: false, busy: false, error: "", recoveryWords: [],
  };
  let index = 0;
  let completedStep = -1;
  const events = new AbortController();
  host.innerHTML = `<section class="auth-screen" aria-label="Set up infraternal">
    <section class="auth-card ui-overlay-surface" id="setup-card" aria-labelledby="setup-title">
      <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
      <ol class="auth-steps" id="setup-steps" aria-label="Setup progress"></ol>
      <div class="auth-viewport" id="setup-viewport"></div>
      <p class="auth-error-line" id="setup-line" role="alert" hidden></p>
      <div class="auth-footer" id="setup-footer"></div>
      <div class="auth-note"><div><p class="auth-message" id="auth-error" role="alert"></p></div></div>
    </section>
  </section>`;
  const initialMessage = host.querySelector<HTMLElement>("#auth-error")!;
  initialMessage.textContent = message;

  let focusingProgrammatically = false;
  const focusInput = (input: HTMLInputElement): void => {
    // Autofocus follows the step's activation source instead of browser focus heuristics.
    focusingProgrammatically = true;
    input.focus({ preventScroll: true });
    focusingProgrammatically = false;
  };
  const markMotion = (instant: boolean): void => {
    host.querySelector<HTMLElement>("#setup-card")!.toggleAttribute("data-no-motion", instant);
  };
  host.addEventListener("pointerdown", () => markMotion(false), { capture: true, signal: events.signal });
  host.addEventListener("focusin", (event) => {
    if (focusingProgrammatically) return;
    const target = event.target;
    if (target instanceof HTMLElement && target.matches("input, button")) {
      markMotion(target.matches(":focus-visible"));
    }
  }, { signal: events.signal });

  function ready(): boolean {
    if (index === 0) return state.token.trim().length >= 8;
    if (index === 1) return validUsername(state.username) && [...state.displayName].length <= DISPLAY_NAME_MAX;
    if (index === 2) return true;
    return state.saved;
  }

  function renderSteps(instant = false): void {
    // The row counts all six setup steps (#1105); this card holds the first four, and only finished ones go back.
    renderSetupSteps(host.querySelector<HTMLOListElement>("#setup-steps")!, {
      current: index,
      ...(completedStep >= 0 ? { justDone: completedStep } : {}),
      instant,
      ...(state.busy ? {} : { goBack: (step: number, instantBack: boolean) => moveTo(step, instantBack) }),
    });
    completedStep = -1;
  }

  function renderPane(direction: "forward" | "back" | "none"): void {
    const { title, lede } = SETUP_STEPS[index]!;
    const viewport = host.querySelector<HTMLElement>("#setup-viewport")!;
    const pane = document.createElement("div");
    pane.className = "auth-pane";
    pane.dataset.direction = direction;
    pane.innerHTML = `<p class="auth-eyebrow">${setupEyebrow(index)}</p><h1 id="setup-title"></h1><p class="auth-lede"></p><div class="auth-pane-body" id="setup-body"></div>`;
    pane.querySelector<HTMLElement>("#setup-title")!.textContent = title;
    pane.querySelector<HTMLElement>(".auth-lede")!.textContent = lede;
    viewport.replaceChildren(pane);
    const body = pane.querySelector<HTMLElement>("#setup-body")!;
    if (index === 0) renderTokenStep(body);
    else if (index === 1) renderIdentityStep(body);
    else if (index === 2) renderPasskeyStep(body);
    else renderRecoveryStep(body);
    fitViewport(viewport, pane, direction !== "none");
    // The approved pointer step glide is the only expected asynchronous layout shift.
    performance.mark("auth-step");
  }

  function renderFooter(): void {
    const footer = host.querySelector<HTMLElement>("#setup-footer")!;
    // While the server's setup finishes, the button is the setup line: busy with its words, or its action.
    const line = index === 3 ? state.setupLine : undefined;
    const waiting = state.busy && !line?.action;
    const nextText = line?.action ?? (index === 2 ? "Create passkey" : index === 3 ? "Open infraternal" : "Continue");
    const busyLabel = line && !line.action ? line.message : state.busy && index === 2 ? "Creating passkey" : nextText;
    footer.innerHTML = `<button class="auth-back" id="setup-back" ${index === 0 || state.busy ? "hidden" : ""}>← back</button>
      <button class="auth-primary" id="setup-next" ${(line?.action || ready()) && !waiting ? "" : "disabled"}>${index === 2 ? KEY_MARK : ""}<span></span>${waiting ? '<span class="busy-count" hidden aria-live="off"></span>' : ""}</button>`;
    footer.querySelector<HTMLElement>("#setup-next > span:not(.busy-count)")!.textContent = busyLabel;
    footer.querySelector<HTMLButtonElement>("#setup-back")!.addEventListener("click", (event) => moveTo(index - 1, event.detail === 0));
    footer.querySelector<HTMLButtonElement>("#setup-next")!.addEventListener("click", (event) => {
      const instant = event.detail === 0;
      markMotion(instant);
      // The line's action runs the setup ceremony from this click, so its passkey prompt keeps the activation.
      if (line?.action) { pressOwnerSetup(); return; }
      if (state.busy || !ready()) return;
      if (index === 0) void validateSetupToken(instant);
      else if (index === 1) moveTo(2, instant);
      else if (index === 2) void createPasskey();
      else void finishSetup(instant);
    });
  }

  function updateReady(): void {
    const next = host.querySelector<HTMLButtonElement>("#setup-next");
    if (next) next.disabled = state.busy || !ready();
  }

  function moveTo(next: number, instant = false): void {
    // Nothing moves while a step's work is in flight (token check, passkey, saving the recovery key).
    if (state.busy) return;
    if (next < 0 || next >= SETUP_STEPS.length || next === index || next > index + 1) return;
    markMotion(instant);
    completedStep = index;
    const direction = next < index ? "back" : "forward";
    index = next;
    state.error = "";
    host.querySelector<HTMLElement>("#auth-error")!.textContent = "";
    showSetupLine("");
    // A step dot that was pressed is redrawn, so focus would fall to the page. Steps with a field focus it themselves;
    // the passkey step has none, so its button takes focus and the keyboard stays in the card.
    const hadFocus = host.contains(document.activeElement);
    renderSteps(instant);
    renderPane(instant ? "none" : direction);
    renderFooter();
    if (hadFocus && !host.contains(document.activeElement)) host.querySelector<HTMLButtonElement>("#setup-next")?.focus({ preventScroll: true });
  }

  function renderTokenStep(body: HTMLElement): void {
    // Command first, then the paste: the person does the steps in the order they read them.
    body.innerHTML = `<p class="auth-label" id="setup-command-label">1. On the server, run:</p>
      <div data-setup-command-row></div>
      <p class="auth-hint" id="setup-replace-hint">Running it again replaces the old token.</p>
      <label class="auth-label" for="setup-token">2. Paste the token</label>
      <input id="setup-token" class="auth-input auth-mono" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" placeholder="paste token" />
      <p class="auth-error-line" id="setup-token-error" role="alert" hidden></p>
      <p class="auth-hint" id="setup-expiry-hint">The token lasts 30 minutes.</p>`;
    const token = body.querySelector<HTMLInputElement>("#setup-token")!;
    const tokenError = body.querySelector<HTMLElement>("#setup-token-error")!;
    const row = createCopyCommand(setupTokenCommand, {
      label: "Copy token command",
      beforeCopy: () => markMotion(true),
      afterCopy(copied) {
        if (!copied) host.querySelector<HTMLElement>("#auth-error")!.textContent = "Copy is unavailable here.";
        row.button.blur();
      },
    });
    row.root.setAttribute("role", "group");
    row.root.setAttribute("aria-labelledby", "setup-command-label");
    row.code.dataset.setupTokenCommand = "";
    row.button.dataset.copyCommand = "";
    body.querySelector("[data-setup-command-row]")!.replaceWith(row.root);
    token.value = state.token;
    token.addEventListener("input", () => {
      markMotion(token.matches(":focus-visible"));
      state.token = token.value;
      tokenError.hidden = true;
      token.removeAttribute("aria-invalid");
      token.removeAttribute("aria-describedby");
      updateReady();
    });
    token.addEventListener("keydown", enterToContinue);
    focusInput(token);
  }

  async function validateSetupToken(instant: boolean): Promise<void> {
    const token = host.querySelector<HTMLInputElement>("#setup-token")!;
    const tokenError = host.querySelector<HTMLElement>("#setup-token-error")!;
    tokenError.hidden = true;
    tokenError.replaceChildren();
    token.removeAttribute("aria-invalid");
    token.removeAttribute("aria-describedby");
    markMotion(true);
    state.busy = true;
    host.querySelector<HTMLElement>("#auth-error")!.textContent = "";
    renderFooter();
    const count = host.querySelector<HTMLElement>("#setup-next .busy-count")!;
    const waiting = loading(count, 400);
    try {
      await checkSetupToken(state.token.trim());
      waiting.done();
      state.busy = false;
      moveTo(1, instant);
    } catch (error: unknown) {
      waiting.done();
      state.busy = false;
      renderFooter();
      if (error instanceof AuthError && error.status === 401) {
        tokenError.textContent = "That token doesn't match. Run the command shown above on the server.";
        tokenError.hidden = false;
        token.setAttribute("aria-invalid", "true");
        token.setAttribute("aria-describedby", "setup-token-error");
        focusInput(token);
      } else {
        host.querySelector<HTMLElement>("#auth-error")!.textContent = safeAuthMessage(error);
      }
    }
  }

  function renderIdentityStep(body: HTMLElement): void {
    body.innerHTML = `<label class="auth-label" for="setup-username">username</label>
      <input id="setup-username" class="auth-input auth-mono" type="text" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="32" placeholder="ada" />
      <p class="auth-hint" id="username-hint" aria-live="polite"></p>
      <label class="auth-label" for="setup-display-name">display name</label>
      <input id="setup-display-name" class="auth-input" type="text" autocomplete="name" maxlength="${DISPLAY_NAME_MAX}" placeholder="Ada Lovelace" />`;
    const username = body.querySelector<HTMLInputElement>("#setup-username")!;
    const displayName = body.querySelector<HTMLInputElement>("#setup-display-name")!;
    const hint = body.querySelector<HTMLElement>("#username-hint")!;
    username.value = state.username;
    displayName.value = state.displayName;
    const refreshHint = () => {
      markMotion(username.matches(":focus-visible") || displayName.matches(":focus-visible"));
      hint.textContent = state.username && !validUsername(state.username)
        ? USERNAME_RULE
        : state.displayName && [...state.displayName].length > DISPLAY_NAME_MAX
          ? `Display names can be at most ${DISPLAY_NAME_MAX} characters.`
          : USERNAME_RULE;
      updateReady();
    };
    username.addEventListener("input", () => {
      state.username = username.value.toLowerCase().replace(/\s+/g, "");
      username.value = state.username;
      if (!state.displayTouched) displayName.value = state.displayName = state.username;
      refreshHint();
    });
    displayName.addEventListener("input", () => {
      state.displayName = displayName.value;
      state.displayTouched = true;
      refreshHint();
    });
    username.addEventListener("keydown", enterToContinue);
    displayName.addEventListener("keydown", enterToContinue);
    refreshHint();
    focusInput(username);
  }

  function renderPasskeyStep(body: HTMLElement): void {
    body.innerHTML = state.error ? '<p class="auth-error-line" id="passkey-error"></p>' : "";
    const error = body.querySelector<HTMLElement>("#passkey-error");
    if (error) error.textContent = state.error;
  }

  function renderRecoveryStep(body: HTMLElement): void {
    recoveryWords(body, state.recoveryWords, state.saved, (saved) => {
      state.saved = saved;
      updateReady();
    }, markMotion);
  }

  async function createPasskey(): Promise<void> {
    markMotion(true);
    state.busy = true;
    state.error = "";
    // The finished dots stop going back while the passkey prompt is up.
    renderSteps(true);
    renderPane("none");
    renderFooter();
    const count = host.querySelector<HTMLElement>("#setup-next .busy-count")!;
    const waiting = loading(count, 400);
    try {
      const displayName = state.displayName.trim() ? state.displayName : state.username;
      const userId = await registerOwner(state.token.trim(), state.username, displayName, async (words, finishRegistration) => {
        waiting.done();
        state.busy = false;
        state.recoveryWords = words.trim().split(/\s+/);
        state.saved = false;
        completedStep = 2;
        index = 3;
        state.finishRegistration = finishRegistration;
        markMotion(true);
        renderSteps(true);
        renderPane("none");
        renderFooter();
        await new Promise<void>((resolve) => { state.completeRecovery = resolve; });
      });
      endSetupLine();
      // The app host survives authentication; listeners must not retain setup secrets
      // or address its removed card when terminal controls receive focus/touches.
      events.abort();
      paneObserver?.disconnect();
      state.token = "";
      state.recoveryWords = [];
      delete state.finishRegistration;
      delete state.completeRecovery;
      onAuthenticated(userId, true, displayName, state.instantCompletion);
    } catch (error: unknown) {
      endSetupLine();
      waiting.done();
      state.busy = false;
      if (error instanceof AuthError && error.code === "setup_unfinished") { restartAfterExpiry(error.message); return; }
      state.error = safeAuthMessage(error);
      host.querySelector<HTMLElement>("#auth-error")!.textContent = "";
      renderSteps(true);
      renderPane("none");
      renderFooter();
    }
  }

  /** Follow the setup line on the card's button and message line while the server's setup finishes. */
  function followSetupLine(): void {
    let stopped = false;
    state.stopSetupLine = () => { stopped = true; };
    void watchOwnerSetup((line) => {
      if (stopped) return;
      if (line) state.setupLine = line; else delete state.setupLine;
      // A line with an action needs the person: its words sit right above the button that carries its action.
      showSetupLine(line?.action ? line.message : "");
      renderFooter();
      revealSetupLine();
    }).then((stop) => {
      if (stopped) stop(); else state.stopSetupLine = () => { stopped = true; stop(); };
    }).catch(() => undefined);
  }

  /** Stop following the setup line and clear it from the card. */
  function endSetupLine(): void {
    state.stopSetupLine?.();
    delete state.stopSetupLine;
    delete state.setupLine;
    showSetupLine("");
  }

  /**
   * Put `message` on the line right above the card's button, or take the line away for `""`. The setup line's words sit
   * by the action they explain, inside the card, so a phone shows them with the button (JSETUP review P3-5).
   */
  function showSetupLine(message: string): void {
    const line = host.querySelector<HTMLElement>("#setup-line")!;
    line.textContent = message;
    line.hidden = !message;
  }

  /**
   * Scroll the card's button, and so the line above it, into view when the line shows. On a phone the recovery words
   * fill the screen and the button sits below them; a line the person cannot see explains nothing (JSETUP review P3-5).
   * "nearest" leaves a page that already shows both where it is.
   */
  function revealSetupLine(): void {
    if (host.querySelector<HTMLElement>("#setup-line")!.hidden) return;
    host.querySelector<HTMLElement>("#setup-footer")!.scrollIntoView({ block: "nearest" });
  }

  /**
   * The setup token ran out before the setup finished (D26 amended 2026-12-12): the server kept no account, so the
   * card starts again at the token step, empty, and says why. The person runs the setup command for a new token.
   */
  function restartAfterExpiry(message: string): void {
    state.token = "";
    state.saved = false;
    state.recoveryWords = [];
    state.error = "";
    delete state.finishRegistration;
    delete state.completeRecovery;
    completedStep = -1;
    index = 0;
    markMotion(true);
    renderSteps(true);
    renderPane("none");
    renderFooter();
    showSetupLine(message);
    revealSetupLine();
  }

  async function finishSetup(instant: boolean): Promise<void> {
    if (!state.saved || state.busy || !state.finishRegistration) return;
    markMotion(true);
    state.busy = true;
    // From here the account is being made: the finished dots stop going back.
    renderSteps(true);
    renderFooter();
    const button = host.querySelector<HTMLButtonElement>("#setup-next")!;
    const waiting = loading(button.querySelector<HTMLElement>(".busy-count")!, 400);
    try {
      await state.finishRegistration();
      waiting.done();
      state.instantCompletion = instant;
      // The account is pending until the server's setup finishes; the card shows the line until then.
      followSetupLine();
      state.completeRecovery?.();
    } catch (error: unknown) {
      waiting.done();
      state.busy = false;
      host.querySelector<HTMLElement>("#auth-error")!.textContent = safeAuthMessage(error);
      renderSteps(true);
      renderFooter();
    }
  }

  function enterToContinue(event: KeyboardEvent): void {
    if (event.key !== "Enter") return;
    const next = host.querySelector<HTMLButtonElement>("#setup-next");
    if (next && !next.disabled) { event.preventDefault(); next.click(); }
  }

  // A focused keyboard action can change readiness, move the pane, and schedule a
  // completed-step spring in one turn. Keep those changes immediate until a pointer
  // action takes over; pointer-driven setup keeps the approved glide.

  let paneObserver: ResizeObserver | undefined;
  renderSteps();
  renderPane("none");
  renderFooter();

  /**
   * Keeps the card fitted to its pane, to the fraction of a pixel. Deliberate pointer step changes and the pane's own
   * content changes glide; a keyboard step and a re-flow from a new width take the new height at once (#1059).
   */
  function fitViewport(viewport: HTMLElement, pane: HTMLElement, animate: boolean): void {
    viewport.style.transition = animate ? "" : "none";
    viewport.style.height = `${pane.offsetHeight}px`;
    if (!animate) void viewport.offsetHeight; // commit the jump before transitions resume
    viewport.style.transition = "";
    paneObserver?.disconnect();
    /** The pane's width at its last size report; `undefined` until the first one. */
    let width: number | undefined;
    paneObserver = new ResizeObserver(([entry]) => {
      const box = entry?.borderBoxSize[0];
      if (!box) return;
      // A new width (a resize, a phone turning) re-wraps the pane's text, a long command most of all. That re-flow is
      // not a step of the flow, so it takes the new height at once: a glide would hold the old height for 240 ms and
      // clip the pane's last line under the footer meanwhile (#1059). Only the flow's own changes (an error line
      // appearing) glide. The first callback reports the size the pane was mounted at, so it is no re-flow.
      const reflow = width !== undefined && box.inlineSize !== width;
      width = box.inlineSize;
      if (reflow) viewport.style.transition = "none";
      // The layout size, not `offsetHeight`: that rounds to whole pixels, and a pane of 349.34 px lost its last 0.34.
      viewport.style.height = `${box.blockSize}px`;
      if (reflow) {
        void viewport.offsetHeight; // commit the jump before transitions resume
        viewport.style.transition = "";
      }
    });
    paneObserver.observe(pane);
  }
}
