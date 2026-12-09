// SPDX-License-Identifier: AGPL-3.0-only
/** The "Store on" rules at New vault (#830 S3): a lone host comes chosen, and nothing ever picks between two. */
import { describe, expect, test } from "bun:test";
import { canCreateVault, storeOnChoice } from "./store-on-choice";

/** One host that stores vaults, as the rule sees it (only its id). */
const one = [{ id: "1" }];
/** Two hosts that store vaults: the case where the app must never choose. */
const two = [{ id: "1" }, { id: "3" }];

describe("storeOnChoice", () => {
  test("a lone host comes chosen", () => {
    expect(storeOnChoice(one)).toBe("1");
  });
  test("with two hosts nothing is chosen, whatever their order", () => {
    expect(storeOnChoice(two)).toBe("");
    expect(storeOnChoice([...two].reverse())).toBe("");
  });
  test("with no host nothing is chosen", () => {
    expect(storeOnChoice([])).toBe("");
  });
  test("the owner's pick stays while it is offered", () => {
    expect(storeOnChoice(two, "3")).toBe("3");
  });
  test("a pick that is no longer offered goes, and two left still choose nothing", () => {
    expect(storeOnChoice([{ id: "1" }, { id: "4" }], "3")).toBe("");
  });
  test("a pick that goes leaves the lone host chosen", () => {
    expect(storeOnChoice(one, "3")).toBe("1");
  });
  test("a lone host chosen for being alone is not kept when a second host turns on", () => {
    // The caller remembers only the owner's pick: no pick yet, so two hosts choose nothing.
    expect(storeOnChoice(one)).toBe("1");
    expect(storeOnChoice(two)).toBe("");
  });
});

describe("canCreateVault", () => {
  test("needs a name and an offered host", () => {
    expect(canCreateVault("Home", "1", two)).toBe(true);
    expect(canCreateVault("Home", "", two)).toBe(false);
    expect(canCreateVault("   ", "1", two)).toBe(false);
    expect(canCreateVault("Home", "9", two)).toBe(false);
  });
});
