// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Whether this server's setup is still unfinished, and the quiet retries that finish it (#801 U5,
 * D498; orch GO 2026-12-12 on review P2-B).
 *
 * A new server gets its signed roster from the owner's new account page: that page, and no other,
 * signs the roster genesis (`roster-genesis.on-demand.ts`, review P2-3). One failed attempt must not
 * leave the server without a roster for good, because a host with no roster admits no peer and no
 * device can join. So while the owner's page stays open and no roster exists, the attempt runs again
 * on a capped backoff, without a word, and the page shows one plain line the whole time
 * ({@link SETUP_LINE}). When the backoff gives up, the line gains a Retry action that starts the
 * same backoff again. Line and action go away as soon as a roster exists.
 *
 * A later sign-in on a browser and account that trust no roster (the owner closed the tab before the
 * genesis finished, or the signer never loaded) signs nothing: only the owner's new account page
 * may (P2-3). There, when the server confirms it has no roster at all, the same line shows with no
 * action ("unfinished"), and it goes once a roster exists; the D498 question takes it from there.
 *
 * This module owns only the state and the timing; it touches no DOM. The signed-in shell draws the
 * line as one persistent toast (`canvas/product.ts`), and `auth.ts` supplies the attempts.
 */

/** The line the page shows while the server's setup is unfinished (orch wording, 2026-12-12). */
export const SETUP_LINE = "Your account isn't set up yet, finishing setup…";

/** The label of the action offered once the quiet retries gave up. */
export const SETUP_RETRY = "Retry";

/**
 * The waits between quiet attempts, in milliseconds: 2, 4, 8 and 16 s, then every 30 s (the same
 * steps as the shell's other quiet retries, TASTE "No manual refresh"). A server restart or a host
 * that is still starting (K1) is usually back within the first few steps; 30 s keeps a long outage
 * from costing more than two requests a minute.
 */
export const SETUP_BACKOFF_MS: readonly number[] = [2_000, 4_000, 8_000, 16_000, 30_000];

/**
 * How long the quiet attempts go on before the line offers Retry, in milliseconds: 10 minutes. Long
 * enough to outlast a server restart, the server's own start lock (120 s) and a slow host start;
 * short enough that a server that really cannot finish says so while the owner is still there.
 */
export const SETUP_GIVE_UP_MS = 10 * 60_000;

/**
 * Where the setup stands: nothing to show; quiet attempts running (`finishing`); the attempts gave
 * up and Retry is offered (`stopped`); or a later sign-in found no roster and may not sign one
 * (`unfinished`).
 */
export type SetupPhase = "none" | "finishing" | "stopped" | "unfinished";

/**
 * What one attempt came to: the roster exists now (`done`), try again after the next wait
 * (`retry`), or stop without a line (`stop`: the person signed out, so there is no seed to sign
 * with). An attempt that throws counts as `retry`.
 */
export type SetupOutcome = "done" | "retry" | "stop";

/** Time and waiting, injectable so tests can step through the backoff by hand. */
export interface SetupClock {
  /** Milliseconds on a monotonic clock. */
  now(): number;
  /** Resolves after `ms` milliseconds. */
  wait(ms: number): Promise<void>;
}

/** The real clock: `performance.now` and `setTimeout`. */
const realClock: SetupClock = {
  now: () => performance.now(),
  wait: (ms) => new Promise<void>((done) => setTimeout(done, ms)),
};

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
/** The owner page's attempt, kept so Retry can run it again. */
let ownerAttempt: (() => Promise<SetupOutcome>) | undefined;
/** Bumped by every new run and by {@link endRosterSetup}, so a superseded run stops at its next step. */
let generation = 0;
/** The run in progress, settled when there is none (tests wait on it). */
let running: Promise<void> = Promise.resolve();

/** Move to `next` and tell every listener, once per change. */
function setPhase(next: SetupPhase): void {
  if (next === phase) return;
  phase = next;
  for (const listener of [...listeners]) listener(next);
}

/** Where the setup stands now. */
export function rosterSetupPhase(): SetupPhase {
  return phase;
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

/** Run attempts until one finishes, the give-up time passes, or a newer run replaces this one. */
async function attemptUntilDone(attempt: () => Promise<SetupOutcome>, mine: number): Promise<void> {
  const started = clock.now();
  for (let failures = 1; ; failures += 1) {
    let outcome: SetupOutcome;
    try { outcome = await attempt(); } catch { outcome = "retry"; }
    if (mine !== generation) return;
    if (outcome === "done" || outcome === "stop") { ownerAttempt = undefined; setPhase("none"); return; }
    const delay = setupBackoff(failures);
    if (clock.now() - started + delay > SETUP_GIVE_UP_MS) { setPhase("stopped"); return; }
    await clock.wait(delay);
    if (mine !== generation) return;
  }
}

/**
 * Finish the server's setup from the owner's new account page: run `attempt` now and, while it
 * does not finish, again after each backoff step, showing the line the whole time. Only the owner's
 * new account page calls it (P2-3). Never rejects.
 */
export function finishRosterSetup(attempt: () => Promise<SetupOutcome>): Promise<void> {
  ownerAttempt = attempt;
  const mine = ++generation;
  setPhase("finishing");
  running = attemptUntilDone(attempt, mine);
  return running;
}

/**
 * The line's Retry action: start the owner page's attempts again, with a fresh backoff. Does
 * nothing unless they gave up (`stopped`). Never rejects.
 */
export function retryRosterSetup(): Promise<void> {
  if (phase !== "stopped" || !ownerAttempt) return running;
  return finishRosterSetup(ownerAttempt);
}

/**
 * A later sign-in on a browser and account that trust no roster: ask `hasRoster` whether the server
 * has one, and show the line without an action while it has none (module docs). `hasRoster` is
 * asked again by {@link recheckRosterSetup} (the page shown again), and the line goes once it says
 * yes. A failed ask shows nothing. Never rejects.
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
  if (!check || phase === "finishing" || phase === "stopped") return;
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

/**
 * Preview builds only (`&setup=` on the test double's product page, `main.ts`): put the line up
 * in `phase` with attempts that never answer, so a browser spec and a screenshot can show each
 * phase without a server that fails. `stopped` offers Retry, which moves to `finishing`.
 */
export function previewRosterSetup(phase: string | null): void {
  const never = (): Promise<SetupOutcome> => new Promise<SetupOutcome>(() => {});
  if (phase === "finishing") void finishRosterSetup(never);
  if (phase === "stopped") { ownerAttempt = never; generation += 1; setPhase("stopped"); }
  if (phase === "unfinished") { unfinishedCheck = async () => false; setPhase("unfinished"); }
}

/** Forget everything at sign-out: no line, no attempts, no check. */
export function endRosterSetup(): void {
  generation += 1;
  ownerAttempt = undefined;
  unfinishedCheck = undefined;
  setPhase("none");
}
