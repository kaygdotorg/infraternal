// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Whether this server's setup is still unfinished, and the quiet retries that finish it (#801 U5,
 * D498; orch GO 2026-12-12 on review P2-B).
 *
 * A new server gets its signed roster from the owner: only an owner setup ceremony signs the roster
 * genesis (`roster-genesis.on-demand.ts`; review P2-3 as narrowed by the orch 2026-12-12, D501's
 * 18:41 amendment lets the tab sign it). One failed attempt must not leave the server without a
 * roster for good, because a host with no roster admits no peer and no device can join. So while
 * the ceremony's page stays open and no roster exists, the attempt runs again on a capped backoff,
 * without a word, and the page shows one plain line the whole time ({@link SETUP_FINISHING}).
 *
 * A setup ceremony is one window of these attempts (orch Q1, 2026-12-12). It opens the person's
 * roster signer seed once, with an authenticate that asks for the signer's own PRF input
 * (`roster-signer.ts`, #926 P2-1), and holds it only while the window runs: the seed is wiped when
 * the roster exists, when the window gives up (10 minutes), when the page is hidden for good
 * (`pagehide`) and at sign-out. A routine sign-in never opens it. Once the window gives up, the line
 * says the server isn't fully set up and offers {@link SETUP_FINISH}, which asks the person to
 * authenticate again and starts a fresh window.
 *
 * The setup window is bound to the setup token (D26 as amended 2026-12-12). The server spends the
 * token only when the owner and the genesis finish together, and the token lives 30 minutes; until
 * then the new account is a pending setup account that can reach the setup routes and nothing else.
 * So the owner page learns how long the token has left ({@link bindSetupToken}) and stops when it
 * runs out: the quiet attempts give up after min(10 minutes, the token's time left), "Finish setup"
 * is offered only while the token is live, and once it is gone the line says {@link SETUP_EXPIRED}
 * (`expired`): the setup command must be run again, and no account was kept.
 *
 * A later sign-in on a browser and account that trust no roster (a server whose roster was reset)
 * signs nothing by itself: only the setup ceremony signs a genesis (orch ruling 2026-12-12). When the
 * server confirms it has no roster at all, a line says so ("unfinished"), the same for everyone:
 * {@link SETUP_ASK_OWNER}, with no action. It goes once a roster exists, and the D498 question takes
 * it from there. While a ceremony waits for the person, the line says {@link SETUP_AUTHENTICATE}.
 *
 * A passkey prompt right after the passkey was made can be refused, or left hanging, by a browser
 * that wants a fresh press for it (r4 review P3-2, orch 2026-12-12). The page then asks for one
 * more press: the line says {@link SETUP_ONE_MORE} with {@link SETUP_CONTINUE} (`continue`), and
 * the press runs the step that was refused, with the press's activation.
 *
 * Each attempt has a time limit ({@link SETUP_ATTEMPT_LIMIT_MS}, review P3-4): one whose requests
 * never answer is aborted and counts as failed, so the window still gives up on time. Only errors
 * that a later attempt could get past are retried; `auth.ts` maps a final one (signed out, refused,
 * another roster finished) to `stop` (review P3-3).
 *
 * One retried answer says why: the server's own device (its embedded infraternal agent, the default
 * Secrets host the genesis needs, K1) isn't answering, the start's `server_host_silent` 503. After
 * {@link SETUP_HOST_SILENT_AFTER} of those in a row the line says {@link SETUP_HOST_SILENT}
 * (`host-silent`) in place of {@link SETUP_FINISHING}, so the owner is not left with an endless
 * "Finishing…" (#801, jsetup8y). The attempts go on exactly as before; any other answer puts
 * {@link SETUP_FINISHING} back, and the line goes once the roster exists. Only this page counts:
 * the server keeps no state for it.
 *
 * This module owns only the state and the timing, and listens only for `pagehide`; it draws
 * nothing. The signed-in shell draws the line as one persistent toast (`canvas/setup-notice.ts`),
 * and `auth.ts` supplies the ceremony.
 */

/** The line while quiet attempts run (`finishing`; orch wording for review P3-2, 2026-12-12). */
export const SETUP_FINISHING = "Finishing server setup…";

/**
 * The line while quiet attempts run and the last {@link SETUP_HOST_SILENT_AFTER} starts in a row found the server's
 * own device silent (`host-silent`; orch wording, #801). A statement, so it ends with a period like the other
 * sentence lines; only the lines that name an activity in progress end with "…". Still waiting, so the clock glyph.
 */
export const SETUP_HOST_SILENT = "The server's own device isn't answering yet.";

/**
 * How many `server_host_silent` answers in a row turn the line into {@link SETUP_HOST_SILENT}: 3. With the backoff's
 * first waits (2 s, 4 s) that is about 6 s of silence. One or two are the ordinary race with a host that is still
 * starting or restarting next to the server, which {@link SETUP_BACKOFF_MS} expects to clear in its first steps;
 * saying so then would flash a worry that is gone a moment later. A third means the host is really late, and the
 * owner should know what the setup waits for while it keeps trying.
 */
export const SETUP_HOST_SILENT_AFTER = 3;

/** The owner's line once the attempts gave up while the setup token is still live; it offers {@link SETUP_FINISH}. */
export const SETUP_UNFINISHED = "This server isn't fully set up.";

/** The line on a later sign-in while the server has no roster: no action, since only the setup ceremony signs one. */
export const SETUP_ASK_OWNER = "This server isn't fully set up. Ask the owner to finish setup.";

/** The line while a setup ceremony waits for the person to authenticate (orch Q2 wording). */
export const SETUP_AUTHENTICATE = "Waiting for you to authenticate…";

/** The label of the owner's action: run the setup ceremony (orch Q2, P3-2). */
export const SETUP_FINISH = "Finish setup";

/**
 * The line once the setup token ran out before the setup finished (`expired`; D26 amended 2026-12-12). The server
 * removed the pending account with the token, so the only way on is a new token. The server's sign-in refusal for
 * that account says the same words.
 */
export const SETUP_EXPIRED = "Setup didn't finish. Run the setup command again at the server's console.";

/** The line when a passkey prompt needs one more press (`continue`; orch wording, 2026-12-12). */
export const SETUP_ONE_MORE = "One more step to finish setting up.";

/** The label of that press: run the step the browser refused without one. */
export const SETUP_CONTINUE = "Continue";

/**
 * How long a step offered with {@link offerContinueStep} keeps what it holds (a copy of the signer seed, when a new
 * passkey still needs its wrap), in milliseconds: 5 minutes. Long enough to notice the line and press it; short
 * enough that an unanswered offer does not keep a seed in the page. The step is dropped (and wiped) after it, at
 * sign-out and when the page is hidden.
 */
export const SETUP_CONTINUE_HOLD_MS = 5 * 60_000;

/**
 * How long the passkey prompt a {@link SETUP_CONTINUE} press opens may stay open, in milliseconds: 5 minutes. It is
 * both the `timeout` the prompt itself is given and the time after which this module aborts the step and wipes what it
 * holds, one value so the two cannot drift (r5 re-check P3-C; orch 2026-12-12 on r6 P3-F). The seed is held only until
 * the prompt settles anyway, and a prompt we cut off ourselves while the person is still authenticating (a passkey on
 * another device, a security key's PIN) costs more than a slightly longer hold.
 */
export const SETUP_CONTINUE_PROMPT_MS = 5 * 60_000;

/** The line when a press could not ask the server which wraps it holds (orch wording, r6 P3-F). */
export const SETUP_UNREACHABLE = "Couldn't reach the server. Try again.";

/** The line when a press found the account's seed already saved, so it made none: the next press opens it (r6 P3-F). */
export const SETUP_PRESS_AGAIN = "Setup is ready to finish. Press Finish setup again.";

/**
 * A step offered with {@link offerContinueStep}: asks the passkey when pressed. `signal` aborts when the step's time
 * is up or its window ends (sign-out, page hide); the step must then stop and must not save anything.
 */
export type ContinueRun = (signal: AbortSignal) => Promise<void>;

/**
 * The waits between quiet attempts, in milliseconds: 2, 4, 8 and 16 s, then every 30 s (the same
 * steps as the shell's other quiet retries, TASTE "No manual refresh"). A server restart or a host
 * that is still starting (K1) is usually back within the first few steps; 30 s keeps a long outage
 * from costing more than two requests a minute.
 */
export const SETUP_BACKOFF_MS: readonly number[] = [2_000, 4_000, 8_000, 16_000, 30_000];

/**
 * How long the quiet attempts go on before the line offers "Finish setup", in milliseconds: 10 minutes, or less when
 * the setup token has less left ({@link bindSetupToken}). Long
 * enough to outlast a server restart, the server's own start lock (120 s) and a slow host start;
 * short enough that a server that really cannot finish says so while the owner is still there.
 */
export const SETUP_GIVE_UP_MS = 10 * 60_000;

/**
 * Where the setup stands: nothing to show; quiet attempts running (`finishing`), or running while the
 * server's own device keeps not answering (`host-silent`, {@link SETUP_HOST_SILENT}); the attempts gave
 * up and "Finish setup" is offered (`stopped`); a later sign-in found no roster (`unfinished`, no
 * action); a ceremony waits for the person to authenticate (`authenticating`); a passkey prompt
 * needs one more press (`continue`, with "Continue"); or the setup token ran out first (`expired`).
 */
export type SetupPhase = "none" | "finishing" | "host-silent" | "stopped" | "unfinished" | "authenticating" | "continue" | "expired";

/** How a setup bound to its token ended ({@link bindSetupToken}): the roster exists, or the token ran out first. */
export type SetupResult = "done" | "expired";

/**
 * What one attempt came to: the roster exists now (`done`), try again after the next wait
 * (`retry`), try again because the server's own device isn't answering yet (`silent`, the K1 gate's
 * `server_host_silent`; counted for {@link SETUP_HOST_SILENT}), or stop without a line (`stop`: the
 * ceremony's seed is gone, so there is nothing to sign with). An attempt that throws counts as `retry`.
 */
export type SetupOutcome = "done" | "retry" | "silent" | "stop";

/**
 * One setup ceremony's signing window: `attempt` signs with the seed the ceremony opened, and
 * `release` wipes that seed. This module calls `release` exactly once, whenever the window ends.
 */
export interface SetupRun {
  /** One genesis attempt with the ceremony's seed; `signal` aborts once its time is up. */
  attempt(signal: AbortSignal): Promise<SetupOutcome>;
  /** Wipe the ceremony's seed; every later attempt answers `stop`. */
  release(): void;
}

/**
 * Ask the person to authenticate with the signer's PRF input and open their seed: the run to sign
 * with, or `undefined` when they cancelled or the seed could not be opened. Started from a click,
 * so the passkey prompt has the person's activation: it must ask the passkey before any await.
 */
export type SetupCeremony = () => Promise<SetupRun | undefined>;

/**
 * The longest one attempt may take, in milliseconds: 4 minutes. An attempt may itself wait out one
 * `busy` answer (up to 180 s, `roster-genesis.on-demand.ts`) and still needs a start, a signature
 * and a finish after it, so the limit sits above that. The window's remaining time caps it too, down
 * to {@link SETUP_ATTEMPT_FLOOR_MS}, so the line offers "Finish setup" close to the 10 minutes even
 * when a request never answers (review P3-4).
 */
export const SETUP_ATTEMPT_LIMIT_MS = 4 * 60_000;

/**
 * The least time an attempt gets, in milliseconds: 30 s. The last attempt of a window may start
 * with almost no time left; it still gets long enough for a start, a signature and a finish, so it
 * is not cut off mid-finish. A window that never hears back thus gives up within 10.5 minutes.
 */
export const SETUP_ATTEMPT_FLOOR_MS = 30_000;

/** Time and waiting, injectable so tests can step through the backoff by hand. */
export interface SetupClock {
  /** Milliseconds on a monotonic clock. */
  now(): number;
  /** Resolves after `ms` milliseconds. */
  wait(ms: number): Promise<void>;
  /**
   * Resolves once an attempt that started now has run for `ms` milliseconds; `stop` aborts when the
   * attempt ended first, so the timer can go. The real clock uses a timer.
   */
  expire?(ms: number, stop: AbortSignal): Promise<void>;
}

/** The real clock: `performance.now` and `setTimeout`. */
const realClock: SetupClock = {
  now: () => performance.now(),
  wait: (ms) => new Promise<void>((done) => setTimeout(done, ms)),
  expire: realExpire,
};

/** A timer that resolves after `ms`, cleared when `stop` aborts (the attempt finished first). */
function realExpire(ms: number, stop: AbortSignal): Promise<void> {
  return new Promise<void>((done) => {
    const timer = setTimeout(done, ms);
    stop.addEventListener("abort", () => { clearTimeout(timer); }, { once: true });
  });
}

/** The clock the attempts use; tests replace it ({@link useSetupClock}). */
let clock: SetupClock = realClock;

/** Use `next` for every later run (tests step the backoff by hand); without one, the real clock. */
export function useSetupClock(next?: SetupClock): void {
  clock = next ?? realClock;
}

/**
 * The outcome of one genesis attempt (`roster-genesis.on-demand.ts`'s result): made, nothing
 * needed or an anchor already trusted are final; anything else (`unavailable`, `busy` after its
 * one retry, a `pending` anchor that could not be checked yet) is worth another attempt.
 */
export function genesisOutcome(result: string): SetupOutcome {
  return result === "made" || result === "exists" || result === "held" ? "done" : "retry";
}

/** Where the setup stands now ({@link rosterSetupPhase}). */
let phase: SetupPhase = "none";
/** Everyone watching the phase ({@link watchRosterSetup}). */
const listeners = new Set<(phase: SetupPhase) => void>();
/** The owner's setup ceremony, kept so "Finish setup" can run it; absent for anyone else. */
let ownerCeremony: SetupCeremony | undefined;
/**
 * A step waiting for its {@link SETUP_CONTINUE} press ({@link offerContinueStep}): `run` asks the passkey from the
 * press, `drop` wipes what it holds, `back` is the phase to return to, `expiry` ends the hold.
 */
let pendingStep: { run: ContinueRun; drop: () => void; back: SetupPhase; expiry: AbortController } | undefined;
/** The pressed step still running: aborted at sign-out, on page hide and at {@link SETUP_CONTINUE_PROMPT_MS}. */
let pressedStep: AbortController | undefined;
/** The window in progress's seed release; called once when the window ends. */
let release: (() => void) | undefined;
/** Bumped by every new run and by {@link endRosterSetup}, so a superseded run stops at its next step. */
let generation = 0;
/** The run in progress, settled when there is none (tests wait on it). */
let running: Promise<void> = Promise.resolve();

/**
 * Why the last press made nothing, said on the line in place of {@link SETUP_UNFINISHED} ({@link noteSetupPress});
 * kept only while the line offers "Finish setup", and cleared by the next press.
 */
let pressNote: string | undefined;

/**
 * The owner's ceremony calls this before it ends a press without a window, so the press is not silent (r6 P3-F):
 * `note` is {@link SETUP_UNREACHABLE} or {@link SETUP_PRESS_AGAIN}. The line shows it once the press is over.
 */
export function noteSetupPress(note: string): void {
  pressNote = note;
}

/** What the line says in place of {@link SETUP_UNFINISHED} after a press that made nothing, if anything. */
export function setupPressNote(): string | undefined {
  return phase === "stopped" || phase === "unfinished" ? pressNote : undefined;
}

/** Move to `next` and tell every listener, once per change. */
function setPhase(next: SetupPhase): void {
  // A note belongs to the line after one press; any other phase (a new press, a window, no line) ends it.
  if (next !== "stopped" && next !== "unfinished" && next !== "authenticating") pressNote = undefined;
  if (next === phase) return;
  phase = next;
  for (const listener of [...listeners]) listener(next);
}

/** Where the setup stands now. */
export function rosterSetupPhase(): SetupPhase {
  return phase;
}

/**
 * The action the line offers now: "Finish setup" for the owner once the owner page's window gave up
 * (and only while its setup token is live: the token's end moves the line to `expired`); none
 * otherwise, and never on a later sign-in (no ceremony, so no seed can be opened here).
 */
export function setupAction(): string | undefined {
  if (phase === "continue") return pendingStep || ownerCeremony ? SETUP_CONTINUE : undefined;
  if (!ownerCeremony) return undefined;
  return phase === "stopped" ? SETUP_FINISH : undefined;
}

/**
 * The words of the line in `phase` and the label of its action (`action`, absent for none); `undefined` is no line.
 * After a press that made nothing, `note` (from {@link setupPressNote}) says why in place of {@link SETUP_UNFINISHED}.
 * The signed-in page's toast (`canvas/setup-notice.ts`) and the owner's setup card both draw it.
 */
export function setupLine(
  phase: SetupPhase, action = setupAction(), note = setupPressNote(),
): { message: string; action?: string } | undefined {
  if (phase === "none") return undefined;
  if (phase === "finishing") return { message: SETUP_FINISHING };
  if (phase === "host-silent") return { message: SETUP_HOST_SILENT };
  if (phase === "authenticating") return { message: SETUP_AUTHENTICATE };
  if (phase === "continue") return action ? { message: SETUP_ONE_MORE, action } : undefined;
  if (phase === "expired") return { message: SETUP_EXPIRED };
  if (phase === "stopped" && action) return { message: note ?? SETUP_UNFINISHED, action };
  return { message: SETUP_ASK_OWNER };
}

/** The setup token's end on the {@link SetupClock}, while an owner setup is bound to it; `undefined` otherwise. */
let deadline: number | undefined;
/** Stops the timer that expires the setup at {@link deadline}. */
let deadlineTimer: AbortController | undefined;
/** Resolves the promise {@link bindSetupToken} returned, once. */
let settleResult: ((result: SetupResult) => void) | undefined;

/** Milliseconds the setup token has left: unbounded when no setup is bound to one. */
function tokenLeft(): number {
  return deadline === undefined ? Number.POSITIVE_INFINITY : deadline - clock.now();
}

/** End the token binding and resolve its promise with `result`; nothing when no setup is bound. */
function settleSetup(result: SetupResult): void {
  deadlineTimer?.abort();
  deadlineTimer = undefined;
  deadline = undefined;
  const settle = settleResult;
  settleResult = undefined;
  settle?.(result);
}

/**
 * The setup token ran out (or the server refused the setup for good): stop everything, wipe the seed and any held
 * step, and show {@link SETUP_EXPIRED}. The server removes the pending account with the token, so nothing here can
 * finish it any more.
 */
function expireSetup(): void {
  generation += 1;
  dropPendingStep();
  releaseSeed();
  ownerCeremony = undefined;
  unfinishedCheck = undefined;
  setPhase("expired");
  settleSetup("expired");
}

/**
 * Bind the owner's setup to its token, which has `lifeMs` milliseconds left (the registration's `setup_expires_in`;
 * D26 amended 2026-12-12). Call it before the setup window starts. From then on the quiet attempts give up after
 * min({@link SETUP_GIVE_UP_MS}, the time left), "Finish setup" is offered only while the token is live, and at its
 * end the line says {@link SETUP_EXPIRED}. Resolves `done` once the roster exists and `expired` once the token ran
 * out, the server refused the setup, or the page signed out; the owner's setup card waits on it, since the account
 * can reach nothing else until the setup finishes.
 */
export function bindSetupToken(lifeMs: number): Promise<SetupResult> {
  settleSetup("expired");
  // A new registration on the same page (after an expiry sent the card back to the token step) starts afresh.
  if (phase === "expired") setPhase("none");
  const life = Math.max(0, lifeMs);
  deadline = clock.now() + life;
  const timer = new AbortController();
  deadlineTimer = timer;
  const result = new Promise<SetupResult>((settle) => { settleResult = settle; });
  if (life === 0) expireSetup();
  else {
    void (clock.expire ?? realExpire)(life, timer.signal).then(() => {
      if (deadlineTimer === timer && !timer.signal.aborted) expireSetup();
    });
  }
  return result;
}

/**
 * Call `listener` with the phase now and on every change; returns the call that stops it. The shell
 * uses it to put the line up and take it down.
 */
export function watchRosterSetup(listener: (phase: SetupPhase) => void): () => void {
  listeners.add(listener);
  listener(phase);
  return () => { listeners.delete(listener); };
}

/** The wait before the attempt after `failures` failed ones (1-based), from {@link SETUP_BACKOFF_MS}. */
export function setupBackoff(failures: number): number {
  const steps = SETUP_BACKOFF_MS;
  return steps[Math.min(Math.max(failures, 1), steps.length) - 1]!;
}

/** The attempt in flight's controller: aborted when the attempt ends and when its window ends. */
let inFlight: AbortController | undefined;

/**
 * Wipe the current window's seed, once, and abort the attempt in flight, so it drops its copy of
 * the seed and sends nothing more (sign-out, page hide, a newer window; r4 review P3-1).
 */
function releaseSeed(): void {
  inFlight?.abort();
  inFlight = undefined;
  const wipe = release;
  release = undefined;
  wipe?.();
}

/**
 * One attempt within `limit` milliseconds: one that throws, is still running when the limit
 * passes, or is aborted because its window ended, counts as `retry` (the window's own end then
 * stops the loop), and its signal aborts so its requests stop (review P3-4, r4 review P3-1).
 */
async function limitedAttempt(attempt: (signal: AbortSignal) => Promise<SetupOutcome>, limit: number): Promise<SetupOutcome> {
  const controller = new AbortController();
  inFlight = controller;
  const ended = new Promise<"retry">((done) => {
    controller.signal.addEventListener("abort", () => { done("retry"); }, { once: true });
  });
  const expired = (clock.expire ?? realExpire)(limit, controller.signal).then(() => "retry" as const);
  try {
    return await Promise.race([attempt(controller.signal), expired, ended]);
  } catch {
    return "retry";
  } finally {
    controller.abort();
    if (inFlight === controller) inFlight = undefined;
  }
}

/** Run attempts until one finishes, the give-up time passes, or a newer run replaces this one. */
async function attemptUntilDone(attempt: (signal: AbortSignal) => Promise<SetupOutcome>, mine: number): Promise<void> {
  const started = clock.now();
  // A window bound to its setup token gives up no later than the token's end (D26 amended 2026-12-12).
  const giveUp = Math.min(SETUP_GIVE_UP_MS, tokenLeft());
  // `server_host_silent` answers in a row; any other answer starts the count again.
  let silent = 0;
  for (let failures = 1; ; failures += 1) {
    const left = giveUp - (clock.now() - started);
    const outcome = await limitedAttempt(attempt, Math.min(SETUP_ATTEMPT_LIMIT_MS, Math.max(SETUP_ATTEMPT_FLOOR_MS, left)));
    if (mine !== generation) return;
    // A setup bound to its token cannot get past a final refusal (signed out, refused: the token went): it expired.
    if (outcome === "stop" && deadline !== undefined) { expireSetup(); return; }
    if (outcome === "done" || outcome === "stop") {
      ownerCeremony = undefined;
      unfinishedCheck = undefined;
      setPhase("none");
      settleSetup("done");
      return;
    }
    silent = outcome === "silent" ? silent + 1 : 0;
    setPhase(silent >= SETUP_HOST_SILENT_AFTER ? "host-silent" : "finishing");
    const delay = setupBackoff(failures);
    if (clock.now() - started + delay > giveUp) {
      // No attempt fits before the token's end, so offering "Finish setup" would only ask for a refused authenticate.
      if (tokenLeft() <= delay) expireSetup();
      else setPhase("stopped");
      return;
    }
    await clock.wait(delay);
    if (mine !== generation) return;
  }
}

/**
 * Finish the server's setup with `run`, a setup ceremony's window: run its attempt now and, while it
 * does not finish, again after each backoff step, showing the line the whole time. The window's
 * seed is released when the window ends, however it ends. `ceremony` is kept for "Finish setup". Only an
 * owner setup ceremony calls it (review P2-3, narrowed). Never rejects.
 */
export function finishRosterSetup(run: SetupRun, ceremony: SetupCeremony): Promise<void> {
  // The token ran out while the page was still opening the ceremony: nothing can finish this setup any more.
  if (phase === "expired") { run.release(); return running; }
  releaseSeed();
  ownerCeremony = ceremony;
  release = run.release;
  const mine = ++generation;
  setPhase("finishing");
  listenForPageHide();
  running = attemptUntilDone((signal) => run.attempt(signal), mine).finally(() => {
    // A newer window has its own seed; release only this one's, unless it was already released.
    if (release === run.release) releaseSeed();
  });
  return running;
}

/**
 * The line's action, "Finish setup": run the owner's setup
 * ceremony, which asks the person to authenticate, and start a fresh window with the seed it opens.
 * Must be called from the click itself (see {@link SetupCeremony}). The line says
 * {@link SETUP_AUTHENTICATE} while the ceremony waits; a cancelled ceremony puts the action back.
 * Does nothing unless an action is offered. Never rejects.
 */
export function runSetupCeremony(): Promise<void> {
  if (tokenLeft() <= 0) { expireSetup(); return running; }
  const step = phase === "continue" ? takePendingStep() : undefined;
  if (step) return runContinueStep(step);
  const ceremony = ownerCeremony;
  if (!ceremony || setupAction() === undefined) return running;
  const back = phase;
  const mine = ++generation;
  pressNote = undefined;
  setPhase("authenticating");
  let opened: Promise<SetupRun | undefined>;
  try { opened = ceremony(); } catch { opened = Promise.resolve(undefined); }
  running = opened.catch(() => undefined).then((run) => {
    if (mine !== generation) { run?.release(); return; }
    // A note names "Finish setup", so after the owner's Continue the line offers that action with it.
    if (!run) { setPhase(pressNote && back === "continue" ? "stopped" : back); return; }
    return finishRosterSetup(run, ceremony);
  });
  return running;
}

/** Take the step waiting for its press, if any, and stop its hold timer (its `drop` is the caller's now). */
function takePendingStep(): { run: ContinueRun; drop: () => void; back: SetupPhase } | undefined {
  const step = pendingStep;
  pendingStep = undefined;
  step?.expiry.abort();
  return step;
}

/** Drop the step waiting for its press, wiping what it holds; the line goes back to where it was. */
function dropPendingStep(): void {
  const step = takePendingStep();
  if (!step) return;
  step.drop();
  if (phase === "continue") setPhase(step.back);
}

/**
 * Run a pressed step: its passkey prompt starts from the press. What it holds is wiped as soon as the step ends, is
 * aborted at sign-out or page hide, or runs past {@link SETUP_CONTINUE_PROMPT_MS}, whichever is first, and the
 * step's signal tells it to stop (r5 re-check P3-C).
 */
function runContinueStep(step: { run: ContinueRun; drop: () => void; back: SetupPhase }): Promise<void> {
  const mine = generation;
  const controller = new AbortController();
  pressedStep?.abort();
  pressedStep = controller;
  let dropped = false;
  const drop = (): void => { if (!dropped) { dropped = true; step.drop(); } };
  controller.signal.addEventListener("abort", drop, { once: true });
  const stopTimer = new AbortController();
  void (clock.expire ?? realExpire)(SETUP_CONTINUE_PROMPT_MS, stopTimer.signal).then(() => { controller.abort(); });
  setPhase("authenticating");
  let ran: Promise<void>;
  try { ran = step.run(controller.signal); } catch { ran = Promise.resolve(); }
  const ended = new Promise<void>((done) => { controller.signal.addEventListener("abort", () => { done(); }, { once: true }); });
  running = Promise.race([ran.catch(() => undefined), ended]).finally(() => {
    stopTimer.abort();
    drop();
    if (pressedStep === controller) pressedStep = undefined;
    if (mine === generation && phase === "authenticating") setPhase(step.back);
  });
  return running;
}

/** Abort the pressed step still running, if any (sign-out, page hide). */
function abortPressedStep(): void {
  pressedStep?.abort();
  pressedStep = undefined;
}

/**
 * The owner's new account could not ask its passkey for the signer input right after making it
 * (r4 review P3-2): offer {@link SETUP_CONTINUE}, which runs `ceremony` (the setup ceremony, from
 * the press) exactly as "Finish setup" does. Nothing is held meanwhile: the ceremony makes the seed.
 */
export function offerSetupContinue(ceremony: SetupCeremony): void {
  if (phase === "expired") return;
  dropPendingStep();
  generation += 1;
  ownerCeremony = ceremony;
  listenForPageHide();
  setPhase("continue");
}

/**
 * The owner's new account has no seed to sign with (the passkey gave no signer output, or its wrap was not saved):
 * offer {@link SETUP_FINISH} at once, which runs `ceremony` and makes and saves a fresh seed before it signs.
 */
export function offerSetupFinish(ceremony: SetupCeremony): void {
  if (phase === "expired") return;
  dropPendingStep();
  releaseSeed();
  generation += 1;
  ownerCeremony = ceremony;
  listenForPageHide();
  setPhase("stopped");
}

/**
 * A step the browser refused without a fresh press (r4 review P3-2): show {@link SETUP_ONE_MORE}
 * with {@link SETUP_CONTINUE}, whose press calls `run` (which must ask the passkey before any
 * await) with a signal that aborts when its time is up or its window ends. `drop` wipes what the
 * step holds; it is called exactly once: when the pressed step ends or is aborted
 * ({@link SETUP_CONTINUE_PROMPT_MS}), after {@link SETUP_CONTINUE_HOLD_MS} unpressed, at sign-out
 * or when the page is hidden. While a setup window runs (or a ceremony waits for the person),
 * its line stays and the step is dropped at once: its passkey is left without a signer wrap, which
 * the log notes (`ROSTER_SETUP_CONTINUE_DROPPED`) until a follow-up offers to finish that
 * passkey's setup.
 */
export function offerContinueStep(run: ContinueRun, drop: () => void): void {
  dropPendingStep();
  if (phase === "finishing" || phase === "host-silent" || phase === "authenticating") {
    // Names the reason only: nothing about the account, the passkey or the seed.
    console.info("ROSTER_SETUP_CONTINUE_DROPPED", "window running");
    drop();
    return;
  }
  const expiry = new AbortController();
  const step = { run, drop, back: phase, expiry };
  pendingStep = step;
  listenForPageHide();
  setPhase("continue");
  void (clock.expire ?? realExpire)(SETUP_CONTINUE_HOLD_MS, expiry.signal).then(() => {
    if (pendingStep !== step) return;
    console.info("ROSTER_SETUP_CONTINUE_DROPPED", "not pressed in time");
    dropPendingStep();
  });
}

/**
 * A later sign-in on a browser and account that trust no roster: ask `hasRoster` whether the server
 * has one, and show the line while it has none (module docs). The line offers no action: a sign-in
 * never signs a genesis (orch ruling 2026-12-12). `hasRoster` is asked again by
 * {@link recheckRosterSetup} (the page shown again), and the line goes once it says yes. A failed ask
 * shows nothing. Never rejects.
 */
export function noteUnfinishedSetup(hasRoster: () => Promise<boolean>): Promise<void> {
  unfinishedCheck = hasRoster;
  return recheckRosterSetup();
}

/** The server check of a later sign-in's unfinished setup, kept for {@link recheckRosterSetup}. */
let unfinishedCheck: (() => Promise<boolean>) | undefined;

/** Ask the kept server check again; for the page coming back into view. Never rejects. */
export async function recheckRosterSetup(): Promise<void> {
  const check = unfinishedCheck;
  if (!check || (phase !== "none" && phase !== "unfinished")) return;
  const mine = generation;
  let exists: boolean;
  try { exists = await check(); } catch { return; }
  if (mine !== generation || check !== unfinishedCheck) return;
  if (exists) unfinishedCheck = undefined;
  setPhase(exists ? "none" : "unfinished");
}

/** Settles once the attempts in progress have finished, given up or been replaced (tests wait on it). */
export function rosterSetupSettled(): Promise<void> {
  return running;
}

/** Whether the `pagehide` listener is on (added once, on the first window). */
let pageHideListening = false;

/**
 * Wipe the seed when the page goes away (`pagehide`: closed, navigated, or put in the back-forward
 * cache), so a page kept in memory holds no seed (orch Q1). The window stops; a page shown again
 * offers "Finish setup", which asks to authenticate again.
 */
function listenForPageHide(): void {
  if (pageHideListening || typeof globalThis.addEventListener !== "function") return;
  pageHideListening = true;
  globalThis.addEventListener("pagehide", stopForPageHide);
}

/** The `pagehide` handler ({@link listenForPageHide}); exported for tests, which have no page to hide. */
export function stopForPageHide(): void {
  dropPendingStep();
  abortPressedStep();
  if (release === undefined) return;
  generation += 1;
  releaseSeed();
  setPhase(ownerCeremony ? "stopped" : "none");
}

/**
 * Preview builds only (`&setup=` on the test double's product page, `main.ts`): put the line up
 * in `phase` with attempts that never answer, so a browser spec and a screenshot can show each
 * phase without a server that fails. `stopped` and `continue` offer an action whose ceremony never
 * answers, so it shows {@link SETUP_AUTHENTICATE}; `expired` shows {@link SETUP_EXPIRED}; `host-silent`
 * shows {@link SETUP_HOST_SILENT} over a window whose attempts never answer.
 */
export function previewRosterSetup(phase: string | null): void {
  const never = (): Promise<never> => new Promise<never>(() => {});
  const ceremony: SetupCeremony = never;
  if (phase === "finishing" || phase === "host-silent") void finishRosterSetup({ attempt: never, release: () => {} }, ceremony);
  if (phase === "host-silent") setPhase("host-silent");
  if (phase === "stopped") { ownerCeremony = ceremony; generation += 1; setPhase("stopped"); }
  if (phase === "unfinished") { unfinishedCheck = async () => false; setPhase("unfinished"); }
  if (phase === "expired") { generation += 1; setPhase("expired"); }
  if (phase === "continue") offerSetupContinue(ceremony);
}

/** Forget everything at sign-out: wipe the window's seed; no line, no attempts, no check. */
export function endRosterSetup(): void {
  settleSetup("expired");
  generation += 1;
  dropPendingStep();
  abortPressedStep();
  releaseSeed();
  ownerCeremony = undefined;
  unfinishedCheck = undefined;
  setPhase("none");
}
