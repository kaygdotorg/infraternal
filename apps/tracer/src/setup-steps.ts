// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The step indicator of first-time setup (#1105, owner ruling 2026-12-16): one row of numbered dots joined by bars, and
 * the "step N of 6" line above each card's title, counted over the whole setup.
 *
 * Setup is six cards drawn by three modules: the sign-up wizard (`onboarding-setup.on-demand.ts`, steps 1 to 4: token,
 * name, passkey, recovery key), "Set up device connections" (`device-connections-step.on-demand.ts`, step 5) and "Add
 * your server's computer" (`own-device-step.on-demand.ts`, step 6, with the join-link approval and its success card).
 * Each card draws this same row, so setup never looks finished while steps are left: before #1105 the wizard counted
 * four steps and the last two cards had no count at all.
 *
 * The row is an ordered list (`ol.auth-steps`, styled in `auth.css`). A finished step shows the shared tick (D99);
 * the step that was just finished draws its tick on as the next card arrives. Only the wizard lets a person go back,
 * and only within its own four steps: once the account exists (steps 5 and 6) a finished dot is no longer a button
 * target, since there is nothing to go back to. Steps 5 and 6 are offers: "Not now" on either ends setup at once with
 * the welcome, and the command palette and Settings offer them later, so the row never needs a "skipped" state. Step 5
 * also counts as done when the page skips its card because the server has nothing to set up.
 */
import { tick } from "../../../packages/ui/src/tick";

/** How many steps setup has, across all its cards. */
export const SETUP_STEP_COUNT = 6;
/** The zero-based step of "Set up device connections". */
export const DEVICE_CONNECTIONS_STEP = 4;
/** The zero-based step of "Add your server's computer", the last one. */
export const OWN_DEVICE_STEP = 5;

/** The line above a setup card's title, for the zero-based `step`: "step 5 of 6". */
export function setupEyebrow(step: number): string {
  return `step ${step + 1} of ${SETUP_STEP_COUNT}`;
}

/** What the row shows. */
export interface SetupStepsView {
  /** The zero-based step on screen. Every step before it is done; {@link SETUP_STEP_COUNT} marks all six done. */
  current: number;
  /** A step finished just now: its tick draws on (at once when `instant`) instead of showing already drawn. */
  justDone?: number;
  /** True for a change made from the keyboard, which moves nothing. */
  instant?: boolean;
  /** When set, each finished step is a button that calls this to go back to it; without it the dots only show. */
  goBack?: (step: number, instant: boolean) => void;
}

/**
 * Draws the row into `list` as `view`, replacing what was there. Every dot is a button so it reads as a step to
 * assistive tech ("Step 2, done", with `aria-current` on the step on screen); a dot that can't be pressed is disabled.
 * @example
 * renderSetupSteps(card.querySelector("ol.auth-steps")!, { current: DEVICE_CONNECTIONS_STEP, justDone: 3 });
 */
export function renderSetupSteps(list: HTMLOListElement, view: SetupStepsView): void {
  const { current, justDone, goBack } = view;
  // Under reduced motion the tick shows drawn at once: drawing it on the next frame would flash an empty dot for one.
  // (`matchMedia` is checked for because the unit suite draws the row without a browser.)
  const instant = view.instant === true || (typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches);
  list.innerHTML = Array.from({ length: SETUP_STEP_COUNT }, (_, i) => {
    const done = i < current;
    const active = i === current;
    const enabled = done && goBack !== undefined;
    const tip = enabled ? `Go back to step ${i + 1}` : `Step ${i + 1}`;
    return `<li class="${done ? "is-done" : active ? "is-current" : ""}">
      <button class="auth-dot" type="button" data-goto="${i}" data-tip="${tip}" ${enabled ? "" : "disabled"} aria-label="Step ${i + 1}${done ? ", done" : ""}" ${active ? 'aria-current="step"' : ""}>${done ? `<span class="tick-host" data-completed="${i}"></span>` : `<span>${i + 1}</span>`}</button>
      ${i < SETUP_STEP_COUNT - 1 ? '<span class="auth-step-bar"></span>' : ""}</li>`;
  }).join("");
  list.querySelectorAll<HTMLElement>(".tick-host").forEach((element) => {
    const step = Number(element.dataset.completed);
    const check = tick(element, step !== justDone || instant);
    if (step !== justDone || instant) return;
    requestAnimationFrame(() => check.set(true));
  });
  if (!goBack) return;
  list.querySelectorAll<HTMLButtonElement>("[data-goto]:not(:disabled)").forEach((button) => {
    button.addEventListener("click", (event) => goBack(Number(button.dataset.goto), event.detail === 0));
  });
}

/**
 * How a later setup card arrived: from the step right before it, finished just now, so that step's tick draws on.
 * `instant` is true when it was finished from the keyboard, which moves nothing. A card drawn again (a retry, a
 * cancelled approval, an expired link) has no arrival and shows its ticks already drawn.
 */
export interface SetupArrival {
  /** True for a press from the keyboard. */
  instant: boolean;
}

/**
 * Draws the row of a card after the wizard into `card`'s `ol.auth-steps`, with step `current` on screen and no way
 * back: the account exists by then. `arrival` draws the tick of the step before `current` on.
 */
export function renderLaterSetupSteps(card: ParentNode, current: number, arrival?: SetupArrival): void {
  const list = card.querySelector<HTMLOListElement>("ol.auth-steps")!;
  renderSetupSteps(list, arrival ? { current, justDone: current - 1, instant: arrival.instant } : { current });
}

/**
 * The row and the "step N of 6" line as markup for a card that shows step `step`; the card then calls
 * {@link renderLaterSetupSteps} on it (its dots need the tick). The line is left out when `step` is past the last one.
 */
export function setupStepsMarkup(step: number): string {
  const eyebrow = step < SETUP_STEP_COUNT ? `<p class="auth-eyebrow">${setupEyebrow(step)}</p>` : "";
  return `<ol class="auth-steps" aria-label="Setup progress"></ol>${eyebrow}`;
}
