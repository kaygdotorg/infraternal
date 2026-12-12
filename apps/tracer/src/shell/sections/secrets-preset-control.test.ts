// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The order of what the "How often to unlock" row does (#830, D503): a new pick closes an open question, an older
 * change's answer never repaints over a newer pick, and a failure puts the stored value back with one line, never a value
 * nobody confirmed.
 */
import { beforeEach, expect, test } from "bun:test";
import type { PresetReading, UnlockPreset } from "./secrets-preset";
import { FAILED_LINE, OUTCOME_LINES, createPresetControl, type LooseningAnswer, type PresetView } from "./secrets-preset-control";
import type { PendingLoosening, PresetChange, PresetChanger } from "./secrets-preset-loosen";

/** What the view was told, in order: `set <preset>`, `say <line>` or `say -`, `ask <from> <to>`, `close`. */
let screen: string[];
/** The answer of the last question asked. */
let asked: LooseningAnswer | undefined;
/** What the fake changer was asked, in order. */
let calls: string[];
/** The fake changer's answer to a start; a test replaces it. */
let begin: () => Promise<PendingLoosening | "locked" | "unsupported" | "cancelled">;
/** The fake changer's answer to a confirm; a test replaces it. */
let confirm: () => Promise<PresetChange>;
/** The fake changer's answer to a tightening; a test replaces it. */
let tighten: () => Promise<PresetChange>;
/** The fake store's answer. */
let read: () => Promise<PresetReading>;

/** A view that records what it is told. */
const view: PresetView = {
  set: (preset) => { screen.push(`set ${preset}`); },
  say: (line) => { screen.push(`say ${line ?? "-"}`); },
  ask: (from, to, answer) => { asked = answer; screen.push(`ask ${from} ${to}`); return () => { screen.push("close"); }; },
};

/** A changer whose answers the test sets. */
const changer: PresetChanger = {
  tighten: (to) => { calls.push(`tighten ${to}`); return tighten(); },
  beginLoosening: (from, to) => { calls.push(`begin ${from} ${to}`); return begin(); },
  confirmLoosening: () => { calls.push("confirm"); return confirm(); },
  cancelLoosening: () => { calls.push("cancel"); },
};

/** A promise the test settles later, and the way to settle it. */
function held<T>(): { promise: Promise<T>; settle(value: T): void } {
  let settle!: (value: T) => void;
  return { promise: new Promise<T>((resolve) => { settle = resolve; }), settle };
}

/** Lets every queued callback run. */
const settled = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/** A controller started on `preset`. */
async function started(preset: UnlockPreset) {
  read = async () => ({ preset });
  const control = createPresetControl(view, changer, () => read());
  await control.load();
  screen = [];
  calls = [];
  return control;
}

beforeEach(() => {
  screen = [];
  calls = [];
  asked = undefined;
  begin = async () => ({ from: "careful", to: "relaxed" });
  confirm = async () => "changed";
  tighten = async () => "changed";
});

test("a second pick while the question is open closes it, and the tightening wins", async () => {
  const control = await started("balanced");
  const first = control.save("relaxed");
  await settled();
  expect(screen).toEqual(["say -", "set balanced", "ask balanced relaxed"]);
  await control.save("careful");
  await first;
  expect(calls).toEqual(["begin balanced relaxed", "cancel", "tighten careful"]);
  expect(screen).toContain("close");
  expect(screen.filter((line) => line.startsWith("set "))).toEqual(["set balanced"]);
  // The closed question's answer can no longer loosen.
  asked!.confirm();
  await settled();
  expect(calls).toEqual(["begin balanced relaxed", "cancel", "tighten careful", "confirm"]);
});

test("a stale tightening's answer is not shown once a newer pick came", async () => {
  const control = await started("balanced");
  const answer = held<PresetChange>();
  tighten = () => answer.promise;
  const first = control.save("careful");
  await control.save("balanced"); // a newer pick, the same as stored
  screen = [];
  read = async () => ({ preset: "relaxed" });
  answer.settle("stale");
  await first;
  await settled();
  expect(screen).toEqual([]);
});

test("a refresh that answers after a newer pick does not repaint", async () => {
  const control = await started("balanced");
  tighten = async () => "stale";
  const reading = held<PresetReading>();
  read = () => reading.promise;
  const first = control.save("careful");
  await settled();
  await control.save("balanced");
  screen = [];
  reading.settle({ preset: "careful", fallback: "missing" });
  await first;
  await settled();
  expect(screen).toEqual([]);
});

test("a failed passkey lookup puts the stored preset back with one line, and the save does not fail", async () => {
  const control = await started("careful");
  begin = async () => { throw new Error("wraps failed"); };
  await control.save("relaxed");
  expect(screen).toEqual(["say -", "set careful", "set careful", `say ${FAILED_LINE}`]);
});

test("a failed tightening puts the stored preset back with one line, and the save does not fail", async () => {
  const control = await started("relaxed");
  tighten = async () => { throw new Error("storage failed"); };
  await control.save("careful");
  expect(screen).toEqual(["say -", "set relaxed", `say ${FAILED_LINE}`]);
});

test("a loosening the tab cannot check says so and keeps the stored preset", async () => {
  const control = await started("careful");
  begin = async () => "unsupported";
  await control.save("relaxed");
  expect(screen).toEqual(["say -", "set careful", "set careful", `say ${OUTCOME_LINES.unsupported}`]);
  expect(calls).toEqual(["begin careful relaxed"]);
});

test("a loosening keeps the stored preset on the control until a proof succeeds", async () => {
  const control = await started("careful");
  const lookup = held<PendingLoosening | "locked" | "unsupported" | "cancelled">();
  begin = () => lookup.promise;
  const saving = control.save("relaxed");
  // Before the passkey lookup answers, the control already shows Careful again, not the unconfirmed pick.
  expect(screen).toEqual(["say -", "set careful"]);
  lookup.settle({ from: "careful", to: "relaxed" });
  await settled();
  expect(screen).toEqual(["say -", "set careful", "ask careful relaxed"]);
  asked!.confirm();
  await saving;
  expect(screen).toEqual(["say -", "set careful", "ask careful relaxed", "set relaxed", "say -"]);
});

/** A view with no loosening question, like the web row while no passkey public key reaches a tab. */
const viewWithoutAsk: PresetView = { set: view.set, say: view.say };

test("a screen that cannot ask keeps the stored preset on a loosening, says where to loosen, and asks nothing", async () => {
  read = async () => ({ preset: "careful" });
  const control = createPresetControl(viewWithoutAsk, changer, () => read());
  await control.load();
  screen = [];
  calls = [];
  await control.save("relaxed");
  await control.save("balanced");
  expect(screen).toEqual([
    "say -", "set careful", `say ${OUTCOME_LINES.unsupported}`,
    "say -", "set careful", `say ${OUTCOME_LINES.unsupported}`,
  ]);
  // No passkey lookup, no server call, and so no locked line either: unlocking would not let this tab loosen.
  expect(calls).toEqual([]);
});

test("a screen that cannot ask still tightens at once", async () => {
  read = async () => ({ preset: "relaxed" });
  const control = createPresetControl(viewWithoutAsk, changer, () => read());
  await control.load();
  screen = [];
  calls = [];
  await control.save("careful");
  expect(calls).toEqual(["tighten careful"]);
  expect(screen).toEqual(["say -"]);
});

test("picking the stored preset again while the passkey prompt is open cancels the loosening", async () => {
  const control = await started("balanced");
  const proof = held<PresetChange>();
  confirm = () => proof.promise;
  const first = control.save("relaxed");
  await settled();
  asked!.confirm();
  // The prompt is open; the person goes back to the preset the store holds.
  await control.save("balanced");
  expect(calls).toEqual(["begin balanced relaxed", "confirm", "cancel"]);
  proof.settle("cancelled");
  await first;
});

test("picking the stored preset again while the passkey lookup runs cancels the start", async () => {
  const control = await started("balanced");
  const lookup = held<PendingLoosening | "locked" | "unsupported" | "cancelled">();
  begin = () => lookup.promise;
  const first = control.save("relaxed");
  await control.save("balanced");
  expect(calls).toEqual(["begin balanced relaxed", "cancel"]);
  lookup.settle("cancelled");
  await first;
});
