// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's step row (#1105): one count over all six setup cards.
 *
 * - The line above each title counts six steps, from "step 1 of 6" to "step 6 of 6", and the row draws six dots.
 * - The step on screen carries `aria-current`; every step before it reads as done.
 * - Only the wizard's finished steps go back: without a way back, and for any step not yet done, a dot is disabled.
 * - The success card after the last step shows all six done and no "step N of 6" line.
 * - Each later card (steps 5 and 6, and setup's join-link approval) draws the row with its own step.
 *
 * The unit suite has no DOM, so the row is drawn into a stand-in list that keeps its markup and has no dots to find.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DEVICE_CONNECTIONS_STEP, OWN_DEVICE_STEP, SETUP_STEP_COUNT, renderSetupSteps, setupEyebrow, setupStepsMarkup } from "./setup-steps";

/** Draws the row for `current` into a stand-in list and returns each step's markup, in order. */
function rows(current: number, goBack?: (step: number) => void): string[] {
  const list = { innerHTML: "", querySelectorAll: () => [] };
  renderSetupSteps(list as unknown as HTMLOListElement, goBack ? { current, goBack } : { current });
  return list.innerHTML.split("<li").slice(1);
}

test("the count runs over all six steps", () => {
  expect(SETUP_STEP_COUNT).toBe(6);
  expect(DEVICE_CONNECTIONS_STEP).toBe(4);
  expect(OWN_DEVICE_STEP).toBe(5);
  expect(Array.from({ length: SETUP_STEP_COUNT }, (_, i) => setupEyebrow(i))).toEqual([
    "step 1 of 6", "step 2 of 6", "step 3 of 6", "step 4 of 6", "step 5 of 6", "step 6 of 6",
  ]);
});

test("each step on screen is current, the ones before it are done, and only the last has no bar after it", () => {
  for (let current = 0; current < SETUP_STEP_COUNT; current += 1) {
    const steps = rows(current);
    expect(steps).toHaveLength(SETUP_STEP_COUNT);
    steps.forEach((step, i) => {
      expect(step.includes('aria-current="step"')).toBe(i === current);
      expect(step.includes(`aria-label="Step ${i + 1}, done"`)).toBe(i < current);
      expect(step.includes("auth-step-bar")).toBe(i < SETUP_STEP_COUNT - 1);
    });
  }
});

test("finished steps go back only when the card offers a way back, and never forward", () => {
  // The wizard on its recovery step (4 of 6): steps 1 to 3 go back.
  rows(3, () => undefined).forEach((step, i) => {
    expect(step.includes("disabled")).toBe(i >= 3);
    expect(step.includes(`data-tip="Go back to step ${i + 1}"`)).toBe(i < 3);
  });
  // A later card has no way back: the account exists, so every dot only shows.
  for (const step of rows(OWN_DEVICE_STEP)) {
    expect(step).toContain("disabled");
    expect(step).not.toContain("Go back");
  }
});

test("the success card shows all six done and no step line", () => {
  expect(rows(SETUP_STEP_COUNT).every((step) => step.includes(", done\""))).toBe(true);
  expect(setupStepsMarkup(SETUP_STEP_COUNT)).not.toContain("auth-eyebrow");
  expect(setupStepsMarkup(DEVICE_CONNECTIONS_STEP)).toContain(">step 5 of 6<");
  expect(setupStepsMarkup(OWN_DEVICE_STEP)).toContain(">step 6 of 6<");
});

test("every setup card draws the row with its own step", () => {
  const source = (file: string): string => readFileSync(join(import.meta.dir, file), "utf8");
  expect(source("onboarding-setup.on-demand.ts")).toContain("setupEyebrow(index)");
  expect(source("onboarding-setup.on-demand.ts")).not.toContain("of ${SETUP_STEPS.length}");
  expect(source("device-connections-step.on-demand.ts")).toContain("setupStepsMarkup(DEVICE_CONNECTIONS_STEP)");
  expect(source("own-device-step.on-demand.ts")).toContain("setupStepsMarkup(OWN_DEVICE_STEP)");
  expect(source("own-device-step.on-demand.ts")).toContain("setupStepsMarkup(SETUP_STEP_COUNT)");
  expect(source("device-approval.on-demand.ts")).toContain("setup ? setupStepsMarkup(OWN_DEVICE_STEP)");
  // The checking, review and error cards all keep the row during setup.
  expect(source("device-approval.on-demand.ts").match(/\$\{setupRow\(/g)).toHaveLength(3);
});

test("the row's words use no middle dot or long dash", () => {
  const words = [...Array.from({ length: SETUP_STEP_COUNT + 1 }, (_, i) => rows(i, () => undefined).join("")), setupStepsMarkup(0)].join("");
  for (const mark of ["\u00b7", "\u2014"]) expect(words).not.toContain(mark);
});
