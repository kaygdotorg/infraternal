// SPDX-License-Identifier: AGPL-3.0-only
/** The setup page never shows a blank card, and "Open infraternal" acts on the pairing as it is at the press (#784). */
import { expect, test } from "bun:test";
import type { Deployment } from "./deployment";
import {
  STORAGE_ERROR, applyChoice, choiceStatus, connectedServer, openTarget, type ChoiceApi, type SetupApi,
} from "./setup-view";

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

/** The extension's database refusing to open, as the strict read reports it. */
const storageDown = (): Promise<never> => Promise.reject(new DOMException("The database did not open.", "UnknownError"));

/** A write double for "Allow and open": the stored choice, or a store that will not open, and a log of every call. */
function writes(chosen: Deployment | undefined | "down") {
  const calls: string[] = [];
  const browser: ChoiceApi = {
    read: () => chosen === "down" ? storageDown() : Promise.resolve(chosen),
    async clear() { calls.push("clear"); },
    async forget(before) { calls.push(`forget ${before.origin}`); },
    async save(origin) { calls.push(`save ${origin}`); },
    announce() { calls.push("announce"); },
  };
  return { browser, calls };
}

/** Another server, on its own host grant. */
const B: Deployment = { origin: "https://b.example.test", grant: { origins: ["https://b.example.test:443/*"] } };

test("a database that will not open is a storage error, never 'no server chosen' (#830 Neon P2-2)", async () => {
  expect(await choiceStatus({ ...api(A).browser, read: storageDown })).toEqual({ kind: "storage-error" });
  expect(await choiceStatus(api(undefined).browser)).toEqual({ kind: "none" });
  expect(await choiceStatus(api(A).browser)).toEqual({ kind: "allowed", origin: A.origin });
  expect(await choiceStatus(api(A, new Error("permissions unavailable")).browser)).toEqual({ kind: "chosen", origin: A.origin });
  expect(STORAGE_ERROR).toBe("The extension's storage could not be opened. Nothing was changed.");
});

test("Allow and open over a database that will not open writes nothing and tells the worker nothing (#830 Neon P2-2)", async () => {
  const { browser, calls } = writes("down");
  expect(await applyChoice(browser, B)).toBe("storage-error");
  expect(calls).toEqual([]);
});

test("Allow and open: another server forgets the old one, saves, then tells the worker; the same one changes nothing", async () => {
  const change = writes(A);
  expect(await applyChoice(change.browser, B)).toBe("changed");
  expect(change.calls).toEqual([`forget ${A.origin}`, `save ${B.origin}`, "announce"]);
  const same = writes(A);
  expect(await applyChoice(same.browser, A)).toBe("same");
  expect(same.calls).toEqual([]);
  // Firefox: the same host on another port shares the grant, so only the saved choice is cleared.
  const port = writes({ origin: "https://a.example.test:8443", grant: A.grant });
  expect(await applyChoice(port.browser, A)).toBe("changed");
  expect(port.calls).toEqual(["clear", `save ${A.origin}`, "announce"]);
});
