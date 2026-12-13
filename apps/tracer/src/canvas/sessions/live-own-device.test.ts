// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The server's own computer in the sessions service, before and after the person chooses its device (D512, #901 G3,
 * server-own-device.md §7.4): before, a built-in row named like the server stands for it and can't open private
 * terminals yet; after, the chosen device is its only row, and every way of opening a terminal by the server's name
 * reaches that device by its installation ID. A device's name never makes it the server's (Astra G3 P1).
 */
import { expect, test } from "bun:test";
import type { LiveSessionsOptions } from "./live";

/** The page's own matchMedia, put back after the service module loads with a stand-in (its DOM helpers read it). */
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false, addEventListener() {} })) as unknown as typeof matchMedia;
const { createLiveSessions } = await import("./live");
const { besideOpen } = await import("../windows/split.on-demand");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

/** The server's name, as the page learns it at sign-in. */
const SERVER = "atlas";
/** The linked infraternal agent on the server's computer. */
const LINKED = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** Another device, with a name of its own. */
const OTHER = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11";
/** A device that also calls itself like the server: a decoy, or the real one before the person chose it. */
const TWIN = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";

/** A choice kept in memory, as `own-device-choice.ts` keeps it in localStorage. */
function memoryChoice(initial?: string) {
  let chosen = initial;
  return { get: () => chosen, set: (id: string | undefined) => { chosen = id; } };
}

/** A service with only what listing and opening use: no terminal is bound here. */
function service(chosen?: string) {
  const choice = memoryChoice(chosen);
  const sessions = createLiveSessions({ core: {}, connection: {}, host: { name: SERVER, user: "kayg" }, ownDeviceChoice: choice } as unknown as LiveSessionsOptions);
  return Object.assign(sessions, { choice });
}

test("before a device is chosen, the server's computer is the built-in row, not yet able to open private terminals", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: OTHER, name: "studio" }]);
  expect(sessions.hosts().map((entry) => [entry.id, entry.privatePath])).toEqual([["embedded", "not-yet"], [OTHER, undefined]]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER });
  expect(sessions.open(SERVER).hostId).toBeUndefined();
});

test("once its device is chosen, that device is the server's only row, and its name, the built-in name or a split reach it by ID", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
  expect(sessions.chooseOwnDevice(LINKED)).toBe(true);
  expect(sessions.ownDevice()).toBe(LINKED);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, OTHER]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER, hostId: LINKED });
  expect(sessions.open("embedded")).toMatchObject({ host: SERVER, hostId: LINKED });
  // A window still on the built-in row (opened before the choice) splits onto the chosen device.
  const before = { id: "t-1", kind: "terminal" as const, host: SERVER };
  expect(sessions.open(SERVER, { from: before })).toMatchObject({ hostId: LINKED });
  // Other devices are untouched.
  expect(sessions.open("studio")).toMatchObject({ hostId: OTHER });
  expect(sessions.open(OTHER)).toMatchObject({ hostId: OTHER });
});

test("a device named like the server is never taken for it: unchosen, the built-in row stays and the name reaches no device (Astra G3 P1)", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: TWIN, name: SERVER }]);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual(["embedded", TWIN]);
  expect(sessions.open(SERVER).hostId).toBeUndefined();
  expect(sessions.open("embedded").hostId).toBeUndefined();
  expect(sessions.open(SERVER, { from: { id: "t-1", kind: "terminal", host: SERVER } }).hostId).toBeUndefined();
  // With another device chosen, the decoy still gets nothing by the server's name; its own ID still opens it.
  sessions.replaceHosts([{ id: TWIN, name: SERVER }, { id: LINKED, name: "atlas-device" }]);
  sessions.chooseOwnDevice(LINKED);
  expect(sessions.open(SERVER)).toMatchObject({ hostId: LINKED });
  expect(sessions.open(TWIN)).toMatchObject({ hostId: TWIN });
});

test("renaming the chosen device changes nothing: the server's name still reaches it by ID (Astra G3 P1)", () => {
  const sessions = service(LINKED);
  sessions.replaceHosts([{ id: LINKED, name: SERVER }]);
  sessions.replaceHosts([{ id: LINKED, name: "renamed" }, { id: TWIN, name: SERVER }]);
  expect(sessions.ownDevice()).toBe(LINKED);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, TWIN]);
  expect(sessions.open(SERVER)).toMatchObject({ host: "renamed", hostId: LINKED });
});

test("removing or retiring the chosen device drops the choice and brings the built-in row back (Astra G3 P1)", () => {
  for (const leave of ["removed", "retired", "forgotten"] as const) {
    const sessions = service(LINKED);
    sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
    if (leave === "removed") sessions.replaceHosts([{ id: OTHER, name: "studio" }]);
    if (leave === "retired") sessions.replaceHosts([{ id: LINKED, name: SERVER, state: "retired-unreachable" }, { id: OTHER, name: "studio" }]);
    if (leave === "forgotten") sessions.forgetHost(LINKED);
    expect(sessions.ownDevice()).toBeUndefined();
    expect(sessions.hosts()[0]!.id).toBe("embedded");
    expect(sessions.open(SERVER).hostId).toBeUndefined();
    // The same device coming back is not chosen again on its own.
    sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
    expect(sessions.ownDevice()).toBeUndefined();
    expect(sessions.hosts()[0]!.id).toBe("embedded");
  }
});

test("a chosen device still being set up leaves the built-in row; once active it takes over, and retired it is dropped (Astra G3 P2)", () => {
  const sessions = service(LINKED);
  sessions.replaceHosts([{ id: LINKED, name: SERVER, state: "pending" }, { id: OTHER, name: "studio" }]);
  // Pending: the Console doesn't list it, so the built-in row stays and the server's name doesn't reach it.
  expect(sessions.ownDevice()).toBe(LINKED);
  expect(sessions.hosts()[0]!.id).toBe("embedded");
  expect(sessions.open(SERVER).hostId).toBeUndefined();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, OTHER]);
  expect(sessions.open(SERVER)).toMatchObject({ hostId: LINKED });
  sessions.replaceHosts([{ id: LINKED, name: SERVER, state: "retired-unreachable" }, { id: OTHER, name: "studio" }]);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.hosts()[0]!.id).toBe("embedded");
});

test("only a listed device that isn't retired can be chosen; the choice can be taken back", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: TWIN, name: "old", state: "retired-unreachable" }]);
  expect(sessions.chooseOwnDevice(OTHER)).toBe(false);
  expect(sessions.chooseOwnDevice(TWIN)).toBe(false);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.chooseOwnDevice(LINKED)).toBe(true);
  expect(sessions.chooseOwnDevice(undefined)).toBe(true);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.hosts()[0]!.id).toBe("embedded");
});

test("a window with no device gives its splits none, by its own name or the server's (Astra G3 P2)", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
  for (const name of ["studio", SERVER]) {
    const refused = { id: `t-${name}`, kind: "terminal" as const, host: name, noAccess: true };
    const split = sessions.open(name, { from: refused });
    expect(split).toMatchObject({ noAccess: true, splitOf: refused.id });
    expect(split.hostId).toBeUndefined();
  }
});

test("a new window beside a terminal, with or without a session, stays on that terminal's device when names are shared (Astra G3 P2)", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: TWIN, name: SERVER }]);
  const onTwin = sessions.open(TWIN);
  expect(besideOpen(sessions, onTwin)).toMatchObject({ hostId: TWIN, splitOf: onTwin.id });
  expect(besideOpen(sessions, onTwin, "s-7")).toMatchObject({ hostId: TWIN, sessionId: "s-7", splitOf: onTwin.id });
});
