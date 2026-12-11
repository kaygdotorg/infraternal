// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the worker with real port lifetimes and controlled profile storage and fetches. */
import { beforeEach, expect, mock, test } from "bun:test";
import type { Port } from "./browser";
import type { Profile } from "./profile";
import { CHOICE_NOTICE, CHOICE_QUERY } from "./channel";

/** The one deployment the mock grants to the worker. */
const origin = "https://product.example.test";
/** The profile ID returned by the simulated server. */
const profileId = "p".repeat(43);
/** The one-use ticket passed in by the initiating tab. */
const ticket = "t".repeat(43);
/** The worker starts with a paused installation key, made for the chosen server. */
const key = { publicKey: "public", origin, paused: true, key: {} as Profile["key"] };
/** The server each new link key was made for (`createProfile`), in order (#801). */
const createdFor: string[] = [];
/** Hold the extension-owned profile across simulated page requests. */
let stored: Profile | undefined;
/** Capture the worker callback so tests can connect independent ports. */
let accept: (port: Port) => void;
/** Delay the redeem reply until the test chooses to release it. */
let fetchReply: ReturnType<typeof Promise.withResolvers<Response>>;
/** Tell the test when the request has reached the mocked fetch. */
let fetchStarted: ReturnType<typeof Promise.withResolvers<AbortSignal | null | undefined>>;
/** Separate the storage commit from its acknowledgment to the caller. */
let finalWrite: { committed: ReturnType<typeof Promise.withResolvers<void>>; acknowledge: ReturnType<typeof Promise.withResolvers<void>> } | undefined;

/** The servers the worker forgot (host access, page script and choice), in order. */
const forgotten: string[] = [];
/** Every profile write, in order, so a test can see a write that a later one overwrote. */
const writes: (Profile | undefined)[] = [];
/** While set, every profile write waits for it, so later controls queue behind it. */
let saveGate: ReturnType<typeof Promise.withResolvers<void>> | undefined;
/** While set, forgetting a server waits for it: the browser calls of a forget still in flight. */
let forgetGate: Promise<void> | undefined;
/** How often the worker asked for the page bridge. */
let bridgeRuns = 0;
/** The browser's "access granted" listener the worker registered. */
let accessGranted: ((details: { origins?: string[] }) => void) | undefined;
/** Holds `readDeployment` until the test settles it, the way a cold worker's first storage read lags. */
let deploymentRead: Promise<void> = Promise.resolve();
/** The chosen server as the extension's database holds it: what `readDeployment` answers. */
let current: string | undefined = origin;
/** How often the worker dropped its cached read of the choice. */
let cacheDrops = 0;
/** Listeners registered on `storage.onChanged`: the worker must register none (#830). */
const storageListeners: unknown[] = [];
/** This extension's id, as the browser reports it in a port's sender. */
const extensionId = "own-extension-id";
/** The address prefix of this extension's own pages, such as the setup page. */
const extensionUrl = `chrome-extension://${extensionId}/`;
/** While true, the extension's database will not open: the strict read rejects and the lenient one reads "none". */
let storeFails = false;
/** The strict read of the chosen server, as `deployment.ts` gives it. */
async function strictRead() {
  await deploymentRead;
  if (storeFails) throw new DOMException("The database did not open.", "UnknownError");
  return current === undefined ? undefined : { origin: current, grant: { origins: [current + "/*"] } };
}
mock.module("./deployment", () => ({
  readDeploymentStrict: strictRead,
  // Same number of turns as the strict read: several tests depend on the order in which ports are admitted.
  readDeployment: async () => {
    await deploymentRead;
    if (storeFails) return undefined;
    return current === undefined ? undefined : { origin: current, grant: { origins: [current + "/*"] } };
  },
  forgetCachedDeployment: () => { cacheDrops++; },
  ensureBridge: async () => { bridgeRuns++; return undefined; },
  forgetDeployment: async (deployment: { origin: string }) => { forgotten.push(deployment.origin); await forgetGate; },
}));
mock.module("./browser", () => ({
  exactPortGrants: false,
  extension: {
    runtime: {
      id: extensionId,
      getURL: (path: string) => extensionUrl + path,
      onConnect: { addListener(fn: typeof accept) { accept = fn; } },
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
    },
    action: { onClicked: { addListener() {} } },
    commands: { onCommand: { addListener() {} } },
    permissions: {
      contains: async () => true,
      onAdded: { addListener(fn: typeof accessGranted) { accessGranted = fn; } },
      onRemoved: { addListener() {} },
    },
    storage: { onChanged: { addListener(fn: unknown) { storageListeners.push(fn); } } },
  },
}));
mock.module("./profile", () => ({
  async readProfile() { return stored; },
  async saveProfile(value?: Profile, signal?: AbortSignal) {
    if (saveGate) await saveGate.promise;
    signal?.throwIfAborted();
    stored = value;
    writes.push(value);
    if (finalWrite && value?.id && !value.paused) {
      finalWrite.committed.resolve();
      await finalWrite.acknowledge.promise;
    }
  },
  async createProfile(server: string) { createdFor.push(server); return key; },
  async sign() { return "proof"; },
}));
mock.module("./engine", () => ({
  openExtensionPeer() { throw new Error("No terminal expected"); },
}));
await import("./background");

/** Reuse the real fetch interface while overriding its request behavior. */
const originalFetch = globalThis.fetch;
beforeEach(() => {
  stored = key;
  finalWrite = undefined;
  fetchReply = Promise.withResolvers<Response>();
  fetchStarted = Promise.withResolvers<AbortSignal | null | undefined>();
  globalThis.fetch = Object.assign((_input: RequestInfo | URL, init?: RequestInit) => {
    fetchStarted.resolve(init?.signal);
    return fetchReply.promise;
  }, { preconnect: originalFetch.preconnect });
});

/** Create a product-tab port with explicit close and first-reply signals. */
function port() {
  let message: (data: unknown) => void;
  let close: () => void;
  let disconnected = false;
  const state = Promise.withResolvers<Record<string, unknown>>();
  const stopped = Promise.withResolvers<void>();
  accept({
    name: "infraternal-browser-peer",
    sender: { frameId: 0, url: origin, tab: {} },
    onMessage: { addListener(callback) { message = callback; } },
    onDisconnect: { addListener(callback) { close = callback; } },
    postMessage(value) { if (!disconnected) state.resolve(value as Record<string, unknown>); },
    disconnect() {
      if (!disconnected) {
        disconnected = true;
        close();
        stopped.resolve();
      }
    },
  });
  return { send: (data: unknown) => message(data), close: () => { disconnected = true; close(); stopped.resolve(); },
    response: state.promise, stopped: stopped.promise };
}

/** Reply with the same small profile object as the redeem route. */
const reply = () => new Response(JSON.stringify({ id: profileId }));
/** Drain fulfilled continuations before looking at stored state. */
const drain = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/** Advance an enrollment to the receipt and hold its confirmation. */
async function preparedEnrollment() {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  await fetchStarted.promise;
  fetchReply.resolve(reply());
  expect(await tab.response).toEqual({ type: "prepared", id: profileId });
  return tab;
}

test("closing an enrollment port aborts the request and a late reply cannot enable it", async () => {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  const signal = await fetchStarted.promise;
  tab.close();
  fetchReply.resolve(reply());
  await drain();
  expect(stored).toEqual(key);
  expect(signal?.aborted).toBe(true);
});

test("sign-out completes while enrollment is waiting for the server", async () => {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  const signal = await fetchStarted.promise;
  const signout = port();
  signout.send({ type: "signed-out" });
  expect(await signout.response).toEqual({ type: "result", result: {} });
  expect(signal?.aborted).toBe(true);
  fetchReply.resolve(reply());
  await drain();
  expect(stored).toBeUndefined();
}, 500);

for (const type of ["pause", "signed-out"] as const) {
  const stopped = type === "pause" ? key : undefined;
  const result = { type: "result", result: type === "pause" ? { paused: true } : {} };

  test(`${type} without an ID wins before confirmation commits`, async () => {
    const tab = await preparedEnrollment();
    const stop = port();
    stop.send({ type });
    tab.send({ type: "confirm", id: profileId });
    expect(await stop.response).toEqual(result);
    expect(stored).toEqual(stopped);
  });

  test(`${type} without an ID applies to a confirmation that committed before its acknowledgment`, async () => {
    const tab = await preparedEnrollment();
    const committed = Promise.withResolvers<void>();
    const acknowledge = Promise.withResolvers<void>();
    finalWrite = { committed, acknowledge };
    tab.send({ type: "confirm", id: profileId });
    await committed.promise;
    const stop = port();
    try {
      stop.send({ type });
    } finally {
      acknowledge.resolve();
    }
    expect(await stop.response).toEqual(result);
    expect(stored).toEqual(type === "pause" ? { ...key, id: profileId, paused: true } : undefined);
  });
}

test("sign-out with its prepared ID cancels a confirmation that has not committed", async () => {
  const tab = await preparedEnrollment();
  const signOut = port();
  signOut.send({ type: "signed-out", id: profileId });
  tab.send({ type: "confirm", id: profileId });
  expect(await signOut.response).toEqual({ type: "result", result: {} });
  await drain();
  expect(stored).toBeUndefined();
});

test("a lost committed reply keeps the identity for explicit recovery with a fresh approval", async () => {
  const first = port();
  first.send({ type: "redeem", ticket });
  await fetchStarted.promise;
  fetchReply.resolve(reply());
  expect(await first.response).toEqual({ type: "prepared", id: profileId });
  first.close();
  expect(stored).toEqual(key);

  fetchReply = Promise.withResolvers<Response>();
  fetchStarted = Promise.withResolvers<AbortSignal | null | undefined>();
  const retry = port();
  retry.send({ type: "redeem", ticket: "r".repeat(43) });
  await fetchStarted.promise;
  fetchReply.resolve(reply());
  expect(await retry.response).toEqual({ type: "prepared", id: profileId });
  retry.send({ type: "confirm", id: profileId });
  await drain();
  expect(stored).toEqual({ ...key, id: profileId, paused: false });
});

test("a pending approval times out and leaves the saved identity paused", async () => {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  const signal = await fetchStarted.promise;
  expect(signal).toBeDefined();
  await new Promise<void>((resolve) => signal!.addEventListener("abort", () => resolve(), { once: true }));
  fetchReply.resolve(reply());
  await drain();
  expect(stored).toEqual(key);
}, 12_000);

test("Pause stops pending enrollment without queuing behind its fetch", async () => {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  const signal = await fetchStarted.promise;
  const pause = port();
  pause.send({ type: "pause" });
  expect(await pause.response).toEqual({ type: "result", result: { paused: true } });
  expect(signal?.aborted).toBe(true);
  fetchReply.resolve(reply());
  await drain();
  expect(stored).toEqual(key);
}, 500);

test("a matching account-side unlink clears local authority so the installation can re-link", async () => {
  stored = { ...key, id: profileId, paused: false };
  const unlink = port();
  unlink.send({ type: "signed-out", id: profileId });
  expect(await unlink.response).toEqual({ type: "result", result: {} });
  expect(stored).toBeUndefined();
  const before = createdFor.length;
  const identity = port();
  identity.send({ type: "identity" });
  expect(await identity.response).toEqual({ type: "result", result: { publicKey: key.publicKey } });
  expect(stored).toEqual(key);
  // The new key is made for the server the request came from, so it is current only while that server is chosen.
  expect(createdFor.slice(before)).toEqual([origin]);
});

test("account sign-out from an unrelated tab clears only a profile named by the server", async () => {
  const active = { ...key, id: profileId, paused: false };
  stored = active;
  const foreign = port();
  foreign.send({ type: "signed-out", ids: ["o".repeat(43)] });
  expect(await foreign.response).toEqual({ type: "result", result: {} });
  expect(stored).toEqual(active);

  const signedOut = port();
  signedOut.send({ type: "signed-out", ids: ["o".repeat(43), profileId] });
  expect(await signedOut.response).toEqual({ type: "result", result: {} });
  expect(stored).toBeUndefined();
});

test("identity replaces only the stored generation that the server no longer knows", async () => {
  const linked = { ...key, publicKey: "old", id: profileId, paused: false };
  stored = linked;
  const unrelated = port();
  unrelated.send({ type: "identity", staleId: "q".repeat(43) });
  expect(await unrelated.response).toEqual({ type: "refused" });
  expect(stored).toEqual(linked);

  const replacement = port();
  replacement.send({ type: "identity", staleId: profileId });
  expect(await replacement.response).toEqual({ type: "result", result: { publicKey: key.publicKey } });
  expect(stored).toEqual(key);
});

for (const matches of [true, false]) {
  test(`scoped sign-out before the enrollment reply ${matches ? "refuses the revoked profile" : "keeps an unrelated enrollment"}`, async () => {
    const tab = port();
    tab.send({ type: "redeem", ticket });
    await fetchStarted.promise;

    const signOut = port();
    signOut.send({ type: "signed-out", ids: [matches ? profileId : "o".repeat(43)] });
    expect(await signOut.response).toEqual({ type: "result", result: {} });
    expect(stored).toEqual(key);

    fetchReply.resolve(reply());
    const sent = await Promise.race([tab.response, tab.stopped.then(() => ({ type: "closed" }))]);
    if (sent.type === "prepared") tab.send({ type: "confirm", id: profileId });
    await tab.stopped;
    await drain();
    expect(stored).toEqual(matches ? undefined : { ...key, id: profileId, paused: false });
    expect(sent.type).toBe(matches ? "closed" : "prepared");
  });
}

test("a large approval reply cannot become a profile", async () => {
  const tab = port();
  tab.send({ type: "redeem", ticket });
  const signal = await fetchStarted.promise;
  fetchReply.resolve(new Response(JSON.stringify({ id: profileId, padding: "x".repeat(1024) })));
  await new Promise<void>((resolve) => signal!.addEventListener("abort", () => resolve(), { once: true }));
  expect(stored).toEqual(key);
});

test("access granted from anywhere (the browser's own prompt or site menu) makes the worker install the bridge (review #7)", async () => {
  // The E2E grants host access up front, so the real "access granted" event never fires there; this covers the wiring.
  expect(accessGranted).toBeDefined();
  const before = bridgeRuns;
  accessGranted!({ origins: [origin + "/*"] });
  await Promise.resolve();
  expect(bridgeRuns).toBe(before + 1);
});

/**
 * A page port the way the browser gives one to the worker: disconnecting it from the worker's side does NOT fire the
 * worker's own onDisconnect (only the page closing does, through `close`). Records what the worker sent.
 */
function browserPort() {
  let message: ((data: unknown) => void) | undefined;
  let closed: (() => void) | undefined;
  const sent: unknown[] = [];
  let disconnected = false;
  accept({
    name: "infraternal-browser-peer",
    sender: { frameId: 0, url: origin, tab: {} },
    onMessage: { addListener(callback) { message = callback; } },
    onDisconnect: { addListener(callback) { closed = callback; } },
    // Recorded even after a disconnect: a reply to a dropped page is exactly what must never happen.
    postMessage(value) { sent.push(value); },
    disconnect() { disconnected = true; },
  });
  return { send: (data: unknown) => message?.(data), sent, disconnected: () => disconnected, close: () => closed?.() };
}

test("a page that floods messages before admission is dropped and nothing it sent is replayed (security review #1)", async () => {
  const held = Promise.withResolvers<void>();
  deploymentRead = held.promise;
  try {
    const tab = browserPort();
    for (let i = 0; i < 5; i++) tab.send({ type: "status" });
    expect(tab.disconnected()).toBe(true);
    held.resolve();
    await drain();
    // Before the fix, admission still ran later and answered the four buffered requests.
    expect(tab.sent).toEqual([]);
  } finally { deploymentRead = Promise.resolve(); }
});

test("ports still waiting for admission count toward the open-port cap (security review #2)", async () => {
  const held = Promise.withResolvers<void>();
  deploymentRead = held.promise;
  const tabs: ReturnType<typeof browserPort>[] = [];
  try {
    // A cold worker: every port arrives before the first storage read settles.
    for (let i = 0; i < 20; i++) tabs.push(browserPort());
    expect(tabs.filter((tab) => tab.disconnected()).length).toBe(4);
    held.resolve();
    await drain();
    expect(tabs.filter((tab) => !tab.disconnected()).length).toBe(16);
  } finally {
    deploymentRead = Promise.resolve();
    for (const tab of tabs) tab.close();
    await drain();
  }
  // Every place is given back once the pages close: a new port is admitted again.
  const next = browserPort();
  await drain();
  expect(next.disconnected()).toBe(false);
  next.close();
});

/**
 * Opens a choice port the way the browser hands it to the worker. `from` decides the sender: the setup page (an
 * extension page), or a content script in a page of `pageOrigin`; `where` puts it in a subframe or a private tab.
 * Records what the worker sent and whether it closed.
 */
function choicePort(
  name: string, from: "setup" | "content", pageOrigin = origin, id = extensionId,
  where: { frameId?: number; incognito?: boolean } = {},
) {
  const sent: unknown[] = [];
  let disconnected = false;
  const url = from === "setup" ? extensionUrl + "setup.html" : pageOrigin + "/";
  accept({
    name,
    sender: { id, frameId: where.frameId ?? 0, url, tab: { incognito: where.incognito ?? false } },
    onMessage: { addListener() {} },
    onDisconnect: { addListener() {} },
    postMessage(value) { sent.push(value); },
    disconnect() { disconnected = true; },
  });
  return { sent, disconnected: () => disconnected };
}

/** The setup page tells the worker the choice changed; the database already holds `next`. */
function noticeChoice(next: string | undefined): void {
  current = next;
  choicePort(CHOICE_NOTICE, "setup");
}

test("choosing the same server again keeps the link; only a real change forgets it (security review #3)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  noticeChoice(origin);
  await drain();
  expect(stored?.id).toBe(profileId);
  noticeChoice("https://other.example.test");
  await drain();
  expect(stored).toBeUndefined();
});

/** Whether `promise` settles before pending callbacks drain. */
async function settled(promise: Promise<unknown>): Promise<boolean> {
  return Promise.race([promise.then(() => true), drain().then(() => false)]);
}

/** The chosen server becomes `next`, as the setup page's notice tells the worker. */
async function choose(next: string | undefined): Promise<void> {
  noticeChoice(next);
  await drain();
}

/** The address a server moves to in these tests. */
const moved = "https://moved.example.test";

test("a server change closes the old address's ports that have not named an action yet (review P2)", async () => {
  await choose(origin);
  const idle = port();
  await drain();
  expect(await settled(idle.stopped)).toBe(false);
  await choose(moved);
  expect(await settled(idle.stopped)).toBe(true);
});

test("after a server change, a port admitted for the old address cannot send another request (review P2)", async () => {
  await choose(origin);
  const tab = port();
  await drain();
  // Forgetting the server altogether ends it the same way.
  await choose(undefined);
  tab.send({ type: "identity" });
  expect(await settled(tab.stopped)).toBe(true);
  expect(await settled(tab.response)).toBe(false);
  expect(stored).toBeUndefined();
});

test("a control from the old address queued behind a profile write cannot act after a server change (review P2)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: true };
  saveGate = Promise.withResolvers<void>();
  const resume = port();
  resume.send({ type: "resume", id: profileId });
  await drain();
  // Queued behind the held resume write: a pause from the old address.
  const pause = port();
  pause.send({ type: "pause", id: profileId });
  await drain();
  writes.length = 0;
  noticeChoice(moved);
  saveGate.resolve();
  saveGate = undefined;
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(await settled(pause.response)).toBe(false);
  // The resume already writing finished and the move wiped the key; the old address's pause never wrote.
  expect(writes.map((profile) => profile && profile.paused)).toEqual([false, undefined]);
});

test("Disconnect forgets the key, answers the page, then gives back the server's access (#784)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  forgotten.length = 0;
  const tab = port();
  tab.send({ type: "disconnect", id: profileId });
  expect(await tab.response).toEqual({ type: "result", result: {} });
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(stored).toBeUndefined();
  expect(forgotten).toEqual([origin]);
});

test("Disconnect gives back the access even when the extension holds no key for it (#784)", async () => {
  await choose(origin);
  stored = undefined;
  forgotten.length = 0;
  const tab = port();
  tab.send({ type: "disconnect", id: profileId });
  expect(await tab.response).toEqual({ type: "result", result: {} });
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(forgotten).toEqual([origin]);
});

test("once Disconnect replied, the server's tabs are cut off before the forget finishes (P2-1)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  forgotten.length = 0;
  const release = Promise.withResolvers<void>();
  forgetGate = release.promise;
  const idle = port();
  const tab = port();
  tab.send({ type: "disconnect", id: profileId });
  expect(await tab.response).toEqual({ type: "result", result: {} });
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(forgotten).toEqual([origin]);
  // The forget is still in flight. An open port of the server is closed, and a new one gets no answer.
  expect(await settled(idle.stopped)).toBe(true);
  const late = port();
  late.send({ type: "status" });
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(await settled(late.response)).toBe(false);
  release.resolve();
  forgetGate = undefined;
});

test("a Disconnect queued from an old address cannot forget the newer choice (#784)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: true };
  forgotten.length = 0;
  saveGate = Promise.withResolvers<void>();
  const resume = port();
  resume.send({ type: "resume", id: profileId });
  await drain();
  const disconnect = port();
  disconnect.send({ type: "disconnect", id: profileId });
  await drain();
  noticeChoice(moved);
  saveGate.resolve();
  saveGate = undefined;
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(forgotten).toEqual([]);
});


test("the worker does not listen to storage.local at all, so a content script's write there unlinks nothing (#830)", () => {
  // A content script can write `storage.local` ("deployment" included). With no listener, that write cannot abort an
  // enrollment, stop terminals, drop the link key or move the origin ports are admitted for.
  expect(storageListeners).toEqual([]);
});

test("a choice notice from a content script is ignored: no unlink, no stop, no change of admitted origin (#830)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  const idle = port();
  await drain();
  const drops = cacheDrops;
  // The page took over its content script and "announces" another server, with a database that still says `origin`.
  const forged = choicePort(CHOICE_NOTICE, "content");
  current = moved;
  await drain();
  current = origin;
  expect(forged.disconnected()).toBe(true);
  expect(cacheDrops).toBe(drops);
  expect(stored?.id).toBe(profileId);
  expect(await settled(idle.stopped)).toBe(false);
  // A new port of the chosen server is still admitted and answered.
  const tab = port();
  tab.send({ type: "status" });
  expect(await settled(tab.response)).toBe(true);
});

test("a page of the chosen server learns its origin from the worker's database read; other pages learn nothing (#830)", async () => {
  await choose(origin);
  const own = choicePort(CHOICE_QUERY, "content");
  const other = choicePort(CHOICE_QUERY, "content", "https://elsewhere.example.test");
  const foreign = choicePort(CHOICE_QUERY, "content", origin, "another-extension");
  await drain();
  expect(own.sent).toEqual([{ origin }]);
  expect(other.sent).toEqual([{}]);
  expect(foreign.sent).toEqual([{}]);
  expect([own, other, foreign].map((p) => p.disconnected())).toEqual([true, true, true]);
  // No server chosen (or a database that will not open, which reads the same): nobody is told an origin.
  current = undefined;
  const none = choicePort(CHOICE_QUERY, "content");
  await drain();
  expect(none.sent).toEqual([{}]);
  current = origin;
});

test("a notice the worker cannot read keeps the link key and installs nothing, but stops everything (#830 Neon P2-2)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  const idle = port();
  await drain();
  writes.length = 0;
  const runs = bridgeRuns;
  storeFails = true;
  noticeChoice(moved);
  for (let turn = 0; turn < 5; turn++) await drain();
  // Not read as "no server": nothing written or deleted, no bridge, but the open port is closed.
  expect(writes).toEqual([]);
  expect(stored?.id).toBe(profileId);
  expect(bridgeRuns).toBe(runs);
  expect(await settled(idle.stopped)).toBe(true);
  // While the store is down, a page of the old server is not admitted either.
  const tab = port();
  tab.send({ type: "status" });
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(await settled(tab.response)).toBe(false);
  expect(stored?.id).toBe(profileId);
  // The store is back: the next page port makes the worker read the notice it missed, and the move drops the link.
  storeFails = false;
  port();
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(stored).toBeUndefined();
  current = origin;
  await choose(origin);
});

test("a query from another extension is refused at once, without reading the choice (#830 Neon P3-2)", () => {
  // Checked in the same turn as the connect: no database read happens for a sender that can never be told.
  const foreign = choicePort(CHOICE_QUERY, "content", origin, "another-extension");
  expect(foreign.sent).toEqual([{}]);
  expect(foreign.disconnected()).toBe(true);
});

test("a refusal to a port that is already gone does not throw (#830 Neon P3-2)", () => {
  expect(() => accept({
    name: CHOICE_QUERY,
    sender: { id: "another-extension", frameId: 0, url: origin + "/", tab: {} },
    onMessage: { addListener() {} },
    onDisconnect: { addListener() {} },
    postMessage() { throw new Error("Attempting to use a disconnected port object"); },
    disconnect() { throw new Error("Attempting to use a disconnected port object"); },
  })).not.toThrow();
});

test("a query from a subframe or a private tab of the chosen server learns nothing (#830 Neon P3-3)", () => {
  // The address is the chosen server's own, so only the frame and the tab decide the refusal.
  const subframe = choicePort(CHOICE_QUERY, "content", origin, extensionId, { frameId: 1 });
  const incognito = choicePort(CHOICE_QUERY, "content", origin, extensionId, { incognito: true });
  for (const query of [subframe, incognito]) {
    expect(query.sent).toEqual([{}]);
    expect(query.disconnected()).toBe(true);
  }
});

test("after a missed notice, the new server's first choice query reads it and attaches (#830 Neon r2 P2-1)", async () => {
  await choose(origin);
  stored = { ...key, id: profileId, paused: false };
  storeFails = true;
  noticeChoice(moved);
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(stored?.id).toBe(profileId);
  // The store is back. The new server's tab loads, and its content script asks before it opens any bridge port: that
  // query must read the missed notice first, or the worker still thinks the old server is chosen and answers {}.
  storeFails = false;
  const query = choicePort(CHOICE_QUERY, "content", moved);
  for (let turn = 0; turn < 5; turn++) await drain();
  expect(query.sent).toEqual([{ origin: moved }]);
  // The move was applied: the old server's link key is gone, and the old server's pages learn nothing now.
  expect(stored).toBeUndefined();
  const old = choicePort(CHOICE_QUERY, "content", origin);
  await drain();
  expect(old.sent).toEqual([{}]);
  current = origin;
  await choose(origin);
});
