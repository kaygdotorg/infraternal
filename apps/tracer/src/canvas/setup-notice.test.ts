// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The unfinished-setup line (#801 U5, D498, review P2-B, wording for review P3-2): one persistent
 * toast that says "Finishing server setup…" while quiet attempts run, says the server isn't fully
 * set up with the owner's "Finish setup" once they gave up, "Waiting for you to authenticate…"
 * while that ceremony waits, asks anyone else to ask the owner, and leaves once a roster exists;
 * showing the page again asks the server again. A prompt that needs one more press says "One more
 * step to finish setting up." with "Continue" (r4 review P3-2). A setup whose token ran out says it
 * didn't finish, with no action (D26 amended 2026-12-12). While the server's own device keeps not
 * answering, the same toast says so, still waiting with the clock glyph (#801). The toast surface is a recorder.
 */
import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { ICON_ALERT, ICON_CLOCK } from "../../../../packages/ui/src/icons";
import type { ToastController, ToastMessage } from "../../../../packages/ui/src/toast";
import {
  bindSetupToken, endRosterSetup, finishRosterSetup, noteSetupPress, noteUnfinishedSetup, offerSetupContinue, offerSetupFinish,
  rosterSetupPhase, runSetupCeremony, SETUP_ASK_OWNER, SETUP_AUTHENTICATE, SETUP_CONTINUE, SETUP_EXPIRED, SETUP_FINISH, SETUP_FINISHING,
  SETUP_HOST_SILENT, SETUP_ONE_MORE, SETUP_PRESS_AGAIN, SETUP_UNFINISHED, SETUP_UNREACHABLE, type SetupRun, useSetupClock,
} from "../roster-setup";
import { SETUP_NOTICE_KEY, setupNotice, watchSetupNotice } from "./setup-notice";

/** Every toast the recorder was asked to show, in order. */
const shown: ToastMessage[] = [];
/** The toast ids dismissed, in order. */
const dismissed: string[] = [];
/** The toast surface stand-in: each show answers the key as its id. */
const toast = {
  show(value: ToastMessage) { shown.push(value); return value.key ?? value.message; },
  dismiss(id?: string) { if (id !== undefined) dismissed.push(id); },
  focusAction: () => false, setEdge() {}, dispose() {},
} satisfies ToastController;

/** The page's visibility events, kept so a test can show the page again. */
const visibility = new Set<() => void>();
/** The global object, writable, for the document stand-in. */
const globals = globalThis as unknown as Record<string, unknown>;
/** The real `document` (absent under bun), put back after the file. */
const hadDocument = Object.getOwnPropertyDescriptor(globalThis, "document");

beforeAll(() => {
  globals.document = {
    visibilityState: "visible",
    addEventListener: (_type: string, listener: () => void) => { visibility.add(listener); },
    removeEventListener: (_type: string, listener: () => void) => { visibility.delete(listener); },
  };
});
afterAll(() => {
  if (hadDocument) Object.defineProperty(globalThis, "document", hadDocument); else delete globals.document;
  useSetupClock();
});
beforeEach(() => { endRosterSetup(); shown.length = 0; dismissed.length = 0; });

test("the line waits with the clock glyph, offers Finish setup once the attempts give up, and waits for the authenticate", async () => {
  let now = 0;
  useSetupClock({ now: () => now, wait: async (ms) => { now += ms; } });
  const stop = watchSetupNotice(toast, () => {});
  const retrying: SetupRun = { attempt: async () => "retry", release() {} };
  let authenticated: (run: SetupRun | undefined) => void = () => {};
  await finishRosterSetup(retrying, () => new Promise((done) => { authenticated = done; }));
  expect(shown[0]).toMatchObject({ key: SETUP_NOTICE_KEY, message: SETUP_FINISHING, duration: 0, icon: ICON_CLOCK });
  expect(shown[0]?.action).toBeUndefined();
  expect(shown[0]?.dismissible).toBeUndefined();
  const last = shown.at(-1);
  expect(last).toMatchObject({ key: SETUP_NOTICE_KEY, message: SETUP_UNFINISHED, duration: 0, icon: ICON_ALERT });
  expect(last?.action?.label).toBe("Finish setup");

  // The action asks the person to authenticate; the line says so, without an action, meanwhile.
  last?.action?.onSelect();
  expect(rosterSetupPhase()).toBe("authenticating");
  expect(shown.at(-1)).toMatchObject({ message: SETUP_AUTHENTICATE, icon: ICON_CLOCK });
  expect(shown.at(-1)?.action).toBeUndefined();
  authenticated({ attempt: async () => "done", release() {} });
  for (let turn = 0; turn < 5; turn += 1) await Promise.resolve();
  expect(rosterSetupPhase()).toBe("none");
  expect(dismissed).toEqual([SETUP_NOTICE_KEY]);
  stop();
});

test("anyone but the owner is asked to ask the owner, with no action, and showing the page again clears it once a roster exists", async () => {
  let exists = false;
  const stop = watchSetupNotice(toast, () => { void noteUnfinishedSetup(async () => exists); });
  await noteUnfinishedSetup(async () => exists);
  expect(shown).toHaveLength(1);
  expect(shown[0]).toMatchObject({ message: SETUP_ASK_OWNER, icon: ICON_ALERT });
  expect(shown[0]?.action).toBeUndefined();
  exists = true;
  for (const listener of visibility) listener();
  await Promise.resolve();
  await Promise.resolve();
  expect(dismissed).toEqual([SETUP_NOTICE_KEY]);
  stop();
  expect(visibility.size).toBe(0);
});

test("tearing the page down takes the line down", async () => {
  const stop = watchSetupNotice(toast, () => {});
  await noteUnfinishedSetup(async () => false);
  stop();
  expect(dismissed).toEqual([SETUP_NOTICE_KEY]);
});

test("a prompt that needs one more press says so, with Continue and the alert glyph (r4 review P3-2)", () => {
  const stop = watchSetupNotice(toast, () => {});
  offerSetupContinue(async () => undefined);
  expect(shown.at(-1)).toMatchObject({ key: SETUP_NOTICE_KEY, message: SETUP_ONE_MORE, icon: ICON_ALERT, duration: 0, action: { label: SETUP_CONTINUE } });
  stop();
});

test("a Finish setup press that made nothing says why, and the next press clears it (r6 P3-F)", async () => {
  for (const note of [SETUP_UNREACHABLE, SETUP_PRESS_AGAIN]) {
    endRosterSetup();
    shown.length = 0;
    const stop = watchSetupNotice(toast, () => {});
    let presses = 0;
    offerSetupFinish(async () => { presses += 1; if (presses === 1) noteSetupPress(note); return undefined; });
    await runSetupCeremony();
    expect(rosterSetupPhase()).toBe("stopped");
    expect(shown.at(-1)).toMatchObject({ key: SETUP_NOTICE_KEY, message: note, icon: ICON_ALERT, action: { label: SETUP_FINISH } });
    await runSetupCeremony();
    expect(shown.at(-1)).toMatchObject({ message: SETUP_UNFINISHED, action: { label: SETUP_FINISH } });
    stop();
  }
});

test("a setup whose token ran out says it didn't finish, with the alert glyph and no action (D26 amended 2026-12-12)", async () => {
  const stop = watchSetupNotice(toast, () => {});
  expect(await bindSetupToken(0)).toBe("expired");
  expect(rosterSetupPhase()).toBe("expired");
  expect(shown.at(-1)).toMatchObject({ key: SETUP_NOTICE_KEY, message: SETUP_EXPIRED, duration: 0, icon: ICON_ALERT });
  expect(shown.at(-1)?.action).toBeUndefined();
  stop();
});

test("a silent server device updates the same toast in place, still waiting with the clock glyph (#801)", async () => {
  let now = 0;
  const outcomes = ["silent", "silent", "silent", "done"] as const;
  let next = 0;
  useSetupClock({ now: () => now, wait: async (ms) => { now += ms; } });
  const stop = watchSetupNotice(toast, () => {});
  await finishRosterSetup({ attempt: async () => outcomes[next++]!, release() {} }, async () => undefined);
  expect(shown.map((line) => line.message)).toEqual([SETUP_FINISHING, SETUP_HOST_SILENT]);
  expect(shown[1]).toMatchObject({ key: SETUP_NOTICE_KEY, duration: 0, icon: ICON_CLOCK });
  expect(shown[1]?.action).toBeUndefined();
  expect(dismissed).toEqual([SETUP_NOTICE_KEY]);
  expect(setupNotice("host-silent")).toEqual({ message: SETUP_HOST_SILENT, icon: ICON_CLOCK });
  stop();
});
