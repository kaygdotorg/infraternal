// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The server's own computer in the sessions service, before and after it is linked as an ordinary device (D512, #901
 * G3): before, a built-in row named like the server stands for it and can't open private terminals yet; after, the
 * linked device is its only row, and every way of opening a terminal by the server's name reaches that device.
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
/** A second device that also calls itself like the server. */
const TWIN = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";

/** A service with only what listing and opening use: no terminal is bound here. */
function service() {
  return createLiveSessions({ core: {}, connection: {}, host: { name: SERVER, user: "kayg" } } as unknown as LiveSessionsOptions);
}

test("before it is linked, the server's computer is the built-in row, not yet able to open private terminals", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: OTHER, name: "studio" }]);
  expect(sessions.hosts().map((entry) => [entry.id, entry.privatePath])).toEqual([["embedded", "not-yet"], [OTHER, undefined]]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER });
  expect(sessions.open(SERVER).hostId).toBeUndefined();
});

test("once linked, the linked device is the server's only row, and opening by its name, the built-in name or a split reaches it", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, OTHER]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER, hostId: LINKED });
  expect(sessions.open("embedded")).toMatchObject({ host: SERVER, hostId: LINKED });
  // A window still on the built-in row (opened before the list arrived) splits onto the linked device.
  const before = { id: "t-1", kind: "terminal" as const, host: SERVER };
  expect(sessions.open(SERVER, { from: before })).toMatchObject({ hostId: LINKED });
  // Other devices are untouched.
  expect(sessions.open("studio")).toMatchObject({ hostId: OTHER });
  expect(sessions.open(OTHER)).toMatchObject({ hostId: OTHER });
});

test("two devices named like the server can't be told apart: the built-in row stays and the name opens neither", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: TWIN, name: SERVER }]);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual(["embedded", LINKED, TWIN]);
  expect(sessions.open(SERVER)).toMatchObject({ noAccess: true });
  expect(sessions.open(TWIN)).toMatchObject({ hostId: TWIN });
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
