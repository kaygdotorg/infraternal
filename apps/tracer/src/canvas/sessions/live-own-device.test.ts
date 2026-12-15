// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The infraternal agent on your server in the sessions service, driven by the server-recorded `serverAgent` flag (#901, Q10):
 * before a host is marked, a built-in row named like the server stands for it and can't open private terminals yet;
 * once a host carries `serverAgent: true`, that host is its only row, and every way of opening a terminal by the
 * server's name reaches that host by its installation ID. A device's name never makes it the server's (#901 G3).
 */
import { expect, test } from "bun:test";
import type { LiveSessionsOptions } from "./live";
import { syncAdmittedHosts } from "./hosts";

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
/** A device that also calls itself like the server: a decoy, never marked as the infraternal agent on your server. */
const TWIN = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";

/** A service with only what listing and opening use: no terminal is bound here. */
function service() {
  return createLiveSessions({ core: {}, connection: {}, host: { name: SERVER, user: "kayg" } } as unknown as LiveSessionsOptions);
}

test("before any host is marked serverAgent, the server is the built-in row, not yet able to open private terminals", () => {
  const sessions = service();
  expect(sessions.hostsLoaded()).toBe(false);
  sessions.replaceHosts([{ id: OTHER, name: "studio" }]);
  expect(sessions.hostsLoaded()).toBe(true);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.hosts().map((entry) => [entry.id, entry.privatePath])).toEqual([["embedded", "not-yet"], [OTHER, undefined]]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER });
  expect(sessions.open(SERVER).hostId).toBeUndefined();
});

test("once a host is marked serverAgent, it is the server's only row, and its name, embedded, or a split reach it by ID", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true }, { id: OTHER, name: "studio" }]);
  expect(sessions.ownDevice()).toBe(LINKED);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, OTHER]);
  expect(sessions.open(SERVER)).toMatchObject({ host: SERVER, hostId: LINKED });
  expect(sessions.open("embedded")).toMatchObject({ host: SERVER, hostId: LINKED });
  // A window still on the built-in row (opened before the mark) splits onto the marked host.
  const before = { id: "t-1", kind: "terminal" as const, host: SERVER };
  expect(sessions.open(SERVER, { from: before })).toMatchObject({ hostId: LINKED });
  // Other devices are untouched.
  expect(sessions.open("studio")).toMatchObject({ hostId: OTHER });
  expect(sessions.open(OTHER)).toMatchObject({ hostId: OTHER });
});

test("a device named like the server is never taken for it: unmarked, the built-in row stays and the name reaches no device", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: TWIN, name: SERVER }]);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual(["embedded", TWIN]);
  expect(sessions.open(SERVER).hostId).toBeUndefined();
  expect(sessions.open("embedded").hostId).toBeUndefined();
  expect(sessions.open(SERVER, { from: { id: "t-1", kind: "terminal", host: SERVER } }).hostId).toBeUndefined();
  // With another host marked serverAgent, the decoy still gets nothing by the server's name; its own ID still opens it.
  sessions.replaceHosts([{ id: TWIN, name: SERVER }, { id: LINKED, name: "atlas-device", serverAgent: true }]);
  expect(sessions.open(SERVER)).toMatchObject({ hostId: LINKED });
  expect(sessions.open(TWIN)).toMatchObject({ hostId: TWIN });
});

test("renaming the marked host changes nothing: the server's name still reaches it by ID", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true }]);
  sessions.replaceHosts([{ id: LINKED, name: "renamed", serverAgent: true }, { id: TWIN, name: SERVER }]);
  expect(sessions.ownDevice()).toBe(LINKED);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, TWIN]);
  expect(sessions.open(SERVER)).toMatchObject({ host: "renamed", hostId: LINKED });
});

test("moving the serverAgent mark or losing the marked host updates ownDevice immediately", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true }, { id: OTHER, name: "studio" }]);
  expect(sessions.ownDevice()).toBe(LINKED);
  // Pending or retired host does not hide the built-in row.
  sessions.replaceHosts([{ id: LINKED, name: SERVER, serverAgent: true, state: "pending" }, { id: OTHER, name: "studio" }]);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.hosts()[0]!.id).toBe("embedded");
  // Moving the mark to another host switches immediately.
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio", serverAgent: true }]);
  expect(sessions.ownDevice()).toBe(OTHER);
  expect(sessions.hosts().map((entry) => entry.id)).toEqual([LINKED, OTHER]);
  // Clearing the mark brings back the built-in row.
  sessions.replaceHosts([{ id: OTHER, name: "studio" }]);
  expect(sessions.ownDevice()).toBeUndefined();
  expect(sessions.hosts()[0]!.id).toBe("embedded");
});

test("a window with no device gives its splits none, by its own name or the server's", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: OTHER, name: "studio" }]);
  for (const name of ["studio", SERVER]) {
    const refused = { id: `t-${name}`, kind: "terminal" as const, host: name, noAccess: true };
    const split = sessions.open(name, { from: refused });
    expect(split).toMatchObject({ noAccess: true, splitOf: refused.id });
    expect(split.hostId).toBeUndefined();
  }
});

test("a new window beside a terminal, with or without a session, stays on that terminal's device when names are shared", () => {
  const sessions = service();
  sessions.replaceHosts([{ id: LINKED, name: SERVER }, { id: TWIN, name: SERVER }]);
  const onTwin = sessions.open(TWIN);
  expect(besideOpen(sessions, onTwin)).toMatchObject({ hostId: TWIN, splitOf: onTwin.id });
  expect(besideOpen(sessions, onTwin, "s-7")).toMatchObject({ hostId: TWIN, sessionId: "s-7", splitOf: onTwin.id });
});

test("syncAdmittedHosts parses server_agent: true and rejects non-true values", async () => {
  const received: unknown[][] = [];
  let onWelcome: (() => void) | undefined;
  const responses = [
    { hosts: [{ id: LINKED, name: SERVER, online: true, server_agent: true }, { id: OTHER, name: "studio", online: true }], next: null },
    { hosts: [{ id: LINKED, name: SERVER, online: true, server_agent: "yes" }], next: null },
  ];
  let index = 0;
  const stop = syncAdmittedHosts({
    isWelcomed: true,
    call: async () => responses[index++]!,
    onWelcome: (listener) => { onWelcome = listener; return () => {}; },
    subscribe: () => () => {},
  }, { replaceHosts: (hosts) => { received.push(hosts); } });
  onWelcome?.();
  await Promise.resolve();
  await Promise.resolve();
  expect(received).toHaveLength(1);
  expect(received[0]).toEqual([
    expect.objectContaining({ id: LINKED, serverAgent: true }),
    expect.not.objectContaining({ serverAgent: true }),
  ]);
  onWelcome?.();
  await Promise.resolve();
  await Promise.resolve();
  // Malformed server_agent drops the page rather than accepting it.
  expect(received).toHaveLength(1);
  stop();
});


test("a failed first host list counts as loaded with no mark so the built-in route can open", async () => {
  const received: unknown[][] = [];
  const stop = syncAdmittedHosts({
    isWelcomed: true,
    call: async () => { throw new Error("offline"); },
    onWelcome: (listener) => { listener(); return () => {}; },
    subscribe: () => () => {},
  }, { replaceHosts: (hosts) => { received.push(hosts); } });
  await new Promise((done) => setTimeout(done, 0));
  expect(received).toEqual([[]]);
  stop();
});
