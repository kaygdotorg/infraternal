/** Tests of the plain words of the Updates controls and of the transitions the double plays. */
import { describe, expect, test } from "bun:test";
import { createUpdatesDouble, UPDATE_SCENARIOS } from "../mock/updates/double";
import { ago, buttons, edgeConfirm, historyLine, inboxTitle, rollbackConfirm, statusLine } from "./words";

/** A fixed "now" for the word tests. */
const NOW = Date.UTC(2026, 10, 21, 12, 0, 0);

describe("Updates words", () => {
  test("times read as a person says them", () => {
    expect(ago(NOW - 20_000, NOW)).toBe("just now");
    expect(ago(NOW - 60_000, NOW)).toBe("1 minute ago");
    expect(ago(NOW - 2 * 3_600_000, NOW)).toBe("2 hours ago");
    expect(ago(NOW - 3 * 86_400_000, NOW)).toBe("3 days ago");
  });

  test("every scenario of the double has a status sentence, and no status leaks an enum name", () => {
    for (const scenario of UPDATE_SCENARIOS) {
      const facts = scenario.facts(NOW);
      const line = statusLine(facts.state, facts.quietMinutes, facts.automatic);
      expect(line.value.length).toBeGreaterThan(0);
      expect(`${line.value} ${line.detail ?? ""}`).not.toMatch(/rolled-back|downloading|applying|switching|undefined/);
    }
  });

  test("the waiting state names the quiet window and Update now", () => {
    const line = statusLine({ kind: "ready", version: "0.5.0" }, 5);
    expect(line.value).toBe("0.5.0 is ready");
    expect(line.detail).toContain("5 min");
    expect(inboxTitle("0.5.0")).toBe("Update ready · 0.5.0");
  });

  test("with automatic updates off the waiting state promises no install by itself", () => {
    expect(statusLine({ kind: "ready", version: "0.5.0" }, 5, false).detail).toBe("It installs when you choose Update now.");
    expect(statusLine({ kind: "off", reason: "Not root." }, 5).value).toBe("Updates are not available");
  });

  test("download progress is the meter and the percentage", () => {
    expect(statusLine({ kind: "downloading", version: "0.5.0", percent: 61.6 }, 5)).toMatchObject({ meter: 61.6, detail: "62%", mark: "busy" });
  });

  test("an undone update keeps its reason on the history line", () => {
    const line = historyLine({ version: "0.4.0", from: "0.3.9", outcome: "rolled-back", at: NOW - 3_600_000, reason: "It failed its check." }, NOW);
    expect(line).toEqual({ title: "0.4.0 undone", sub: "from 0.3.9 · 1 hour ago\nIt failed its check." });
  });

  test("Roll back says what comes back and what is lost, with named buttons", () => {
    const text = rollbackConfirm("0.4.1", "Everything saved since 0.4.2 is lost.");
    expect(text).toMatchObject({ title: "Go back to 0.4.1?", confirmLabel: "Roll back", cancelLabel: "Keep this version" });
    expect(text.effect).toContain("lost");
  });

  test("buttons: nothing is pressable while work runs or updates are off; Update now only when one is staged", () => {
    const rollback = { available: true as const, copyId: "fixture-copy", to: "0.4.1", lost: "x", since: NOW - 3_600_000 };
    expect(buttons({ state: { kind: "current" }, rollback }, NOW)).toEqual({ check: true, apply: false, rollback: true });
    expect(buttons({ state: { kind: "ready", version: "1" }, rollback }, NOW)).toEqual({ check: true, apply: true, rollback: true });
    expect(buttons({ state: { kind: "checking" }, rollback }, NOW)).toEqual({ check: false, apply: false, rollback: false });
    expect(buttons({ state: { kind: "applying", version: "1", phase: "checking" }, rollback }, NOW)).toEqual({ check: false, apply: false, rollback: false });
    expect(buttons({ state: { kind: "off", reason: "x" }, rollback }, NOW)).toEqual({ check: false, apply: false, rollback: false });
    expect(buttons({ state: { kind: "current" }, rollback: { available: false } }, NOW).rollback).toBe(false);
  });

  test("Roll back is offered for 24 hours after the install and not a minute longer", () => {
    const at = (hoursAgo: number, extra = 0) => ({ available: true as const, copyId: "fixture-copy", to: "0.4.1", lost: "x", since: NOW - hoursAgo * 3_600_000 - extra });
    expect(buttons({ state: { kind: "current" }, rollback: at(23.9) }, NOW).rollback).toBe(true);
    expect(buttons({ state: { kind: "current" }, rollback: at(24, 1) }, NOW).rollback).toBe(false);
    expect(buttons({ state: { kind: "current" }, rollback: at(30) }, NOW).rollback).toBe(false);
  });

  test("switching to Edge asks first and names the risk", () => {
    const ask = edgeConfirm();
    expect(ask.effect).toContain("may break");
    expect([ask.confirmLabel, ask.cancelLabel]).toEqual(["Use Edge", "Stay on Stable"]);
  });
});

describe("the double plays the transitions the buttons cause", () => {
  test("Update now moves ready → installing → up to date on the new version, with a history line and a way back", async () => {
    const double = createUpdatesDouble("ready");
    const seen: string[] = [];
    double.onChange(() => seen.push(double.facts().state.kind));
    await double.apply();
    expect(seen).toEqual(["applying", "applying", "current"]);
    const facts = double.facts();
    expect(facts.running).toBe("0.5.0");
    expect(facts.history[0]).toMatchObject({ version: "0.5.0", from: "0.4.2", outcome: "applied" });
    expect(facts.rollback).toMatchObject({ available: true, copyId: "fixture-copy", to: "0.4.2" });
  });

  test("Roll back puts the previous version back and says so", async () => {
    const double = createUpdatesDouble("current");
    await double.rollback({ to: "0.4.1", copyId: "fixture-copy" });
    expect(double.facts()).toMatchObject({ running: "0.4.1", state: { kind: "rolled-back", version: "0.4.2" }, rollback: { available: false } });
    expect(double.facts().history[0]).toMatchObject({ outcome: "rolled-back", reason: "You rolled it back." });
  });

  test("a refused call says why in a sentence and changes nothing", async () => {
    const double = createUpdatesDouble("current");
    double.refuseNext("Confirm with your passkey first.");
    await expect(double.rollback({ to: "0.4.1", copyId: "fixture-copy" })).rejects.toThrow("Confirm with your passkey first.");
    expect(double.facts().running).toBe("0.4.2");
  });
});
