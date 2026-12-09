// SPDX-License-Identifier: AGPL-3.0-only
/** The window controls rule (#691): a control that would do nothing is not drawn. */
import { expect, test } from "bun:test";
import { controlHasEffect, type ControlContext } from "./window-controls";

/** Three windows on a wide desktop, with room for every split. */
const base: ControlContext = { windows: 3, maximised: false, roomRight: true, roomDown: true, closable: true, phone: false };
/** Asks the rule about one control with a few facts changed. */
const has = (id: string, patch: Partial<ControlContext> = {}): boolean => controlHasEffect(id, { ...base, ...patch });

test("maximise hides for the only window, shows (as restore) while others exist", () => {
  expect(has("maximise", { windows: 1 })).toBe(false);
  expect(has("maximise", { windows: 1, maximised: true })).toBe(false);
  expect(has("maximise")).toBe(true);
  expect(has("maximise", { maximised: true })).toBe(true);
});

test("a lone window with room still splits", () => {
  expect(has("split-right", { windows: 1 })).toBe(true);
  expect(has("split-down", { windows: 1 })).toBe(true);
});

test("splits hide without room, and on a phone", () => {
  expect(has("split-right", { roomRight: false })).toBe(false);
  expect(has("split-down", { roomDown: false })).toBe(false);
  expect(has("split-right", { roomDown: false })).toBe(true);
  expect(has("split-right", { phone: true })).toBe(false);
});

test("close hides only where closing is not allowed", () => {
  expect(has("close", { closable: false })).toBe(false);
  expect(has("close", { windows: 1 })).toBe(true);
});

test("a control with no entry always shows", () => {
  expect(has("something-new", { windows: 1, roomRight: false, roomDown: false, closable: false })).toBe(true);
});
