// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the worker with real port lifetimes and controlled profile storage and fetches. */
import { beforeEach, expect, mock, test } from "bun:test";
import type { Port } from "./browser";
import type { Profile } from "./profile";

const origin = "https://product.example.test";
const profileId = "p".repeat(43);
const ticket = "t".repeat(43);
const key = { publicKey: "public", paused: true, key: {} as CryptoKeyPair };
let stored: Profile | undefined;
let accept: (port: Port) => void;
let fetchReply: ReturnType<typeof Promise.withResolvers<Response>>;
let fetchStarted: ReturnType<typeof Promise.withResolvers<AbortSignal | null | undefined>>;

mock.module("./browser", () => ({
  origin,
  extension: {
    runtime: { onConnect: { addListener(fn: typeof accept) { accept = fn; } } },
    action: { onClicked: { addListener() {} } },
    commands: { onCommand: { addListener() {} } },
    permissions: { contains: async () => true, onRemoved: { addListener() {} } },
  },
}));
mock.module("./profile", () => ({
  async readProfile() { return stored; },
  async saveProfile(value?: Profile, signal?: AbortSignal) { signal?.throwIfAborted(); stored = value; },
  async createProfile() { return key; },
  async sign() { return "proof"; },
}));
mock.module("./engine", () => ({
  openExtensionPeer() { throw new Error("No terminal expected"); },
}));
await import("./background");

const originalFetch = globalThis.fetch;
beforeEach(() => {
  stored = key;
  fetchReply = Promise.withResolvers<Response>();
  fetchStarted = Promise.withResolvers<AbortSignal | null | undefined>();
  globalThis.fetch = Object.assign((_input: RequestInfo | URL, init?: RequestInit) => {
    fetchStarted.resolve(init?.signal);
    return fetchReply.promise;
  }, { preconnect: originalFetch.preconnect });
});

function port() {
  let message: (data: unknown) => void;
  let close: () => void;
  let disconnected = false;
  const state = Promise.withResolvers<Record<string, unknown>>();
  accept({
    name: "infraternal-browser-peer",
    sender: { frameId: 0, url: origin, tab: {} },
    onMessage: { addListener(callback) { message = callback; } },
    onDisconnect: { addListener(callback) { close = callback; } },
    postMessage(value) { if (!disconnected) state.resolve(value as Record<string, unknown>); },
    disconnect() { if (!disconnected) { disconnected = true; close(); } },
  });
  return { send: (data: unknown) => message(data), close: () => { disconnected = true; close(); }, response: state.promise };
}

const reply = () => new Response(JSON.stringify({ id: profileId }));
/** Drain fulfilled continuations before looking at stored state. */
const drain = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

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
