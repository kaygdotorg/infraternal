// SPDX-License-Identifier: AGPL-3.0-only
/** The setup page never shows a blank card, and "Open infraternal" acts on the pairing as it is at the press (#784). */
import { expect, test } from "bun:test";
import type { Deployment } from "./deployment";
import { connectedServer, openTarget, type SetupApi } from "./setup-view";

/** The chosen server in these tests. */
const A: Deployment = { origin: "https://a.example.test", grant: { origins: ["https://a.example.test:443/*"] } };

/** A browser double: the saved choice, the grant answer (or a failure), and a log of bridge calls and outcomes. */
function api(chosen: Deployment | undefined, allowed: boolean | Error = true, bridge: "ok" | "fail" = "ok") {
  const calls: string[] = [];
  const browser: SetupApi = {
    async read() { return chosen; },
    async allowed() { if (allowed instanceof Error) throw allowed; return allowed; },
    async bridge() { calls.push("bridge"); if (bridge === "fail") throw new Error("registration refused"); },
  };
  return { browser, calls };
}

test("chosen and allowed: connected (#784)", async () => {
  expect(await connectedServer(api(A).browser)).toBe(A);
  expect(await connectedServer(api(A).browser, A.origin)).toBe(A);
});

test("nothing chosen, not allowed, or another server suggested: the form (#784)", async () => {
  expect(await connectedServer(api(undefined).browser)).toBeUndefined();
  expect(await connectedServer(api(A, false).browser)).toBeUndefined();
  expect(await connectedServer(api(A).browser, "https://b.example.test")).toBeUndefined();
});

test("the browser's grant check rejects: the form, never a blank card (#784 review P2.1)", async () => {
  expect(await connectedServer(api(A, new Error("permissions unavailable")).browser)).toBeUndefined();
  const failingRead: SetupApi = { ...api(A).browser, read: () => Promise.reject(new Error("storage unavailable")) };
  expect(await connectedServer(failingRead)).toBeUndefined();
});

test("Open puts the bridge in place, then opens the chosen server (#784 review P2.2)", async () => {
  const { browser, calls } = api(A);
  expect(await openTarget(browser)).toBe("https://a.example.test/?browser-extension");
  expect(calls).toEqual(["bridge"]);
});

test("Open after the pairing went away in another tab: back to the form, no bridge (#784 review P2.2)", async () => {
  for (const gone of [api(undefined), api(A, false), api(A, new Error("permissions unavailable"))]) {
    expect(await openTarget(gone.browser)).toBeUndefined();
    expect(gone.calls).toEqual([]);
  }
});

test("Open still opens when the bridge registration fails; the worker registers it on its own (#784)", async () => {
  const { browser, calls } = api(A, true, "fail");
  expect(await openTarget(browser)).toBe("https://a.example.test/?browser-extension");
  expect(calls).toEqual(["bridge"]);
});
