// SPDX-License-Identifier: AGPL-3.0-only
/** The words of the host page's storage switch and its turn-off question (#830 S3): outcomes, counts, no middle dot. */
import { describe, expect, test } from "bun:test";
import { storageHelp, turnOffWords } from "./host-roles-mockup.on-demand";
import { storageScene } from "./vault-storage-preview";

describe("storageHelp", () => {
  test("with no vault here it says only who can open them", () => {
    expect(storageHelp("nix-cache", false, 0, false)).toBe("Only your devices can open them, never this host.");
    expect(storageHelp("nix-cache", true, 0, false)).toBe("Only your devices can open them, never this host.");
  });
  test("on, it gives the count in words", () => {
    expect(storageHelp("build-01", true, 3, false)).toBe("Keeps 3 of your vaults. Only your devices can open them.");
    expect(storageHelp("build-01", true, 1, false)).toBe("Keeps 1 of your vaults. Only your devices can open them.");
  });
  test("off with vaults still there, it says they are closed", () => {
    expect(storageHelp("build-01", false, 3, false)).toBe("3 of your vaults are still here, closed until you turn this on.");
    expect(storageHelp("build-01", false, 1, false)).toBe("1 of your vaults is still here, closed until you turn this on.");
  });
  test("offline, it says why the switch can't change", () => {
    expect(storageHelp("build-01", true, 3, true)).toBe("Keeps 3 of your vaults. Only your devices can open them. build-01 is offline, so this can't change now.");
  });
  test("no mechanism words and no middle dot", () => {
    for (const words of [storageHelp("a", true, 2, true), storageHelp("a", false, 2, false), turnOffWords("a", 2).effect]) {
      expect(words).not.toMatch(/seal|wrap|encrypt|decrypt|passkey|·/i);
    }
  });
});

describe("turnOffWords", () => {
  test("names the host and says exactly what happens to the vaults", () => {
    expect(turnOffWords("build-01", 3)).toEqual({
      title: "Stop storing vaults on build-01?",
      effect: "Your 3 vaults stay on build-01, but no device can open or change them until you turn this back on.",
    });
    expect(turnOffWords("build-01", 1).effect).toBe("Your vault stays on build-01, but no device can open or change it until you turn this back on.");
  });
});

describe("storageScene", () => {
  test("is off without ?storage= and defaults to two hosts", () => {
    expect(storageScene("")).toBeUndefined();
    expect(storageScene("?storage=none")).toBe("none");
    expect(storageScene("?storage=one")).toBe("one");
    expect(storageScene("?storage=")).toBe("two");
  });
});
