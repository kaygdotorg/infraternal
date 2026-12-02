/** Verify the wording of the version and update states. */

import { describe, expect, test } from "bun:test";
import type { VersionFacts } from "./source";
import type { Fleet } from "./updates";
import { panelTitle, pillState, targetNames, updatesAvailable, updatesLine } from "./words";

/** Builds a minimal VersionFacts fixture with an unchecked update state for wording tests. */
const facts = (over: Partial<VersionFacts> = {}): VersionFacts => ({
  version: "0.4.2", copy: "0.4.2-abc", hosts: [], updates: { kind: "unknown" }, ...over,
});
const T = (name: string) => ({ name, from: "0.4.0", to: "0.4.2" });

describe("the Updates value", () => {
  test("each state says one thing, and a press is named by the tooltip", () => {
    expect(updatesLine({ kind: "unknown" })).toEqual({ value: "Check for updates", mark: undefined, tip: "Check this server and every host for updates" });
    expect(updatesLine({ kind: "current" }).value).toBe("Up to date");
    expect(updatesLine({ kind: "current" }).mark).toBe("ok");
    expect(updatesLine({ kind: "checking" })).toMatchObject({ value: "Checking for updates…", mark: "busy" });
    expect(updatesLine({ kind: "failed", reason: "The release server did not answer." })).toMatchObject({ value: "Couldn't check — try again", mark: "off" });
  });

  test("the count agrees with its noun and the question is asked once", () => {
    expect(updatesLine({ kind: "available", targets: [T("a")] }).value).toBe("1 update available — proceed?");
    expect(updatesLine({ kind: "available", targets: [T("a"), T("b"), T("c")] }).value).toBe("3 updates available — proceed?");
    expect(updatesLine({ kind: "updating", targets: [T("a"), T("b")] }).value).toBe("Updating 2…");
    expect(updatesAvailable(2)).toBe("2 updates available");
  });

  test("the tooltip names what a press will update, with this server first-class", () => {
    expect(targetNames([{ name: "this server", server: true, from: "1", to: "2" }, T("build-01"), T("nas")])).toBe("this server, build-01 and nas");
    expect(updatesLine({ kind: "available", targets: [T("nas")] }).tip).toBe("Update nas now");
  });

  test("no value repeats its key, and 'Hosts' is not a second key for the same thing", () => {
    const states: Fleet[] = [{ kind: "unknown" }, { kind: "current" }, { kind: "checking" }, { kind: "failed", reason: "x" }, { kind: "available", targets: [T("a")] }, { kind: "updating", targets: [T("a")] }];
    for (const fleet of states) {
      expect(updatesLine(fleet).value.toLowerCase()).not.toMatch(/^updates\b/);
      expect(updatesLine(fleet).value).not.toMatch(/\bhosts?\b/i);
    }
  });
});

describe("the pill", () => {
  test("up to date is a tick, an update is an exclamation, a failed check is a cross, and nothing known shows no mark", () => {
    expect(pillState(facts(), { kind: "current" }).status).toBe("current");
    expect(pillState(facts(), { kind: "available", targets: [T("a")] }).status).toBe("available");
    expect(pillState(facts(), { kind: "failed", reason: "x" }).status).toBe("offline");
    expect(pillState(facts(), { kind: "unknown" }).status).toBe("unknown");
  });

  test("the tip and the spoken name carry the version and update status", () => {
    const s = pillState(facts(), { kind: "available", targets: [T("a"), T("b")] });
    expect(s.tip).toBe("2 updates available");
    expect(s.label).toBe("Version 0.4.2. 2 updates available. Opens version and updates");
    expect(pillState(facts(), { kind: "unknown" }).tip).toBe("Version 0.4.2");
    expect(pillState(facts(), { kind: "unknown" }).label).toBe("Version 0.4.2. Opens version and updates");
  });

});

test("the panel heading gives the product and version", () => {
  expect(panelTitle(facts())).toBe("infraternal 0.4.2");
});
