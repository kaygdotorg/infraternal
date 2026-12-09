// SPDX-License-Identifier: AGPL-3.0-only
/** The words of the host page's storage switch and its turn-off question (#830 S3): outcomes, counts, no middle dot. */
import { describe, expect, test } from "bun:test";
import { storageHelp, turnOffWords } from "./host-roles-mockup.on-demand";
import { storageScene } from "./vault-storage-preview";

describe("storageHelp", () => {
  test("with no vault here it says only who can open them", () => {
    expect(storageHelp(false, 0, false)).toBe("Only your devices can open them, never this host.");
    expect(storageHelp(true, 0, false)).toBe("Only your devices can open them, never this host.");
  });
  test("on, it gives the count in words", () => {
    expect(storageHelp(true, 3, false)).toBe("Keeps 3 of your vaults. Only your devices can open them.");
    expect(storageHelp(true, 1, false)).toBe("Keeps 1 of your vaults. Only your devices can open them.");
  });
  test("off with vaults still there, it says they are closed", () => {
    expect(storageHelp(false, 3, false)).toBe("3 of your vaults are still here, closed until you turn this on.");
    expect(storageHelp(false, 1, false)).toBe("1 of your vaults is still here, closed until you turn this on.");
  });
  test("offline, it says why the switch can't change", () => {
    expect(storageHelp(true, 3, true)).toBe("Keeps 3 of your vaults. Only your devices can open them. This host is offline, so the switch can't change now.");
  });
  test("no mechanism words and no middle dot", () => {
    for (const words of [storageHelp(true, 2, true), storageHelp(false, 2, false), turnOffWords(2).effect]) {
      expect(words).not.toMatch(/seal|wrap|encrypt|decrypt|passkey|·/i);
    }
  });
});

describe("turnOffWords", () => {
  test("names the host as a chip and says exactly what happens to the vaults", () => {
    expect(turnOffWords(3)).toEqual({
      title: "Stop storing vaults on {host}?",
      effect: "Your 3 vaults stay on {host}, but no device can open or change them until you turn this back on.",
    });
    expect(turnOffWords(1).effect).toBe("Your vault stays on {host}, but no device can open or change it until you turn this back on.");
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
