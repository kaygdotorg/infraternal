// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The key-value store's handle lifetime (#893, #830): a handle the browser closes, or that another context's delete
 * asks to close, is forgotten, so the next call opens again and reads "nothing stored" instead of failing on a dead
 * handle or reading a stale one. A failed open is forgotten too. The roster pin and this device's Secrets preset both
 * rest on this rule.
 */
import { afterAll, beforeEach, expect, test } from "bun:test";
import { createKvStore } from "./kv-store";

/** One open connection in the fake: its own data, and whether it was closed. */
interface FakeHandle {
  data: Map<string, unknown>;
  closed: boolean;
  onclose: (() => void) | null;
  onversionchange: (() => void) | null;
  close(): void;
  createObjectStore(name: string): void;
  transaction(name: string, mode: string): unknown;
}

/** Every handle the fake handed out, oldest first. */
let handles: FakeHandle[] = [];
/** When set, the next open fails once with this error. */
let failNextOpen: Error | undefined;

/**
 * Installs a fake IndexedDB in which each open returns a new handle over an empty database, as after site data was
 * cleared or the database deleted, and a closed handle refuses transactions the way a real one throws InvalidStateError.
 * Requests answer on a later task, like the real API.
 */
function installFake(): void {
  handles = [];
  failNextOpen = undefined;
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = {
    open: () => {
      const request: { result?: FakeHandle; error?: Error; onupgradeneeded?: () => void; onsuccess?: () => void; onerror?: () => void } = {};
      const failure = failNextOpen;
      failNextOpen = undefined;
      setTimeout(() => {
        if (failure) {
          request.error = failure;
          request.onerror?.();
          return;
        }
        const handle: FakeHandle = {
          data: new Map(),
          closed: false,
          onclose: null,
          onversionchange: null,
          close() { handle.closed = true; },
          createObjectStore() {},
          transaction() {
            if (handle.closed) throw new Error("InvalidStateError: the database connection is closing");
            const tx: { oncomplete?: () => void; onerror?: () => void; onabort?: () => void; error: null; objectStore(): unknown } = {
              error: null,
              objectStore: () => ({
                get: (key: string) => {
                  const req: { result?: unknown; onsuccess?: () => void } = {};
                  setTimeout(() => { req.result = handle.data.get(key); req.onsuccess?.(); setTimeout(() => tx.oncomplete?.(), 0); }, 0);
                  return req;
                },
                put: (value: unknown, key: string) => {
                  setTimeout(() => { handle.data.set(key, value); setTimeout(() => tx.oncomplete?.(), 0); }, 0);
                  return {};
                },
              }),
            };
            return tx;
          },
        };
        handles.push(handle);
        request.result = handle;
        request.onupgradeneeded?.();
        request.onsuccess?.();
      }, 0);
      return request;
    },
  };
}

/**
 * The global IndexedDB as this file found it. In the gate every test file shares one process and one module cache, and the
 * roster pin's store keeps the first database it opens for the life of the process. A fake left installed here would be
 * the one a later file's sign-in opens and keeps, and that later file's own double would then never see a request. So the
 * file puts the original back when it ends.
 */
const originalIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");

beforeEach(installFake);

afterAll(() => {
  if (originalIndexedDb) Object.defineProperty(globalThis, "indexedDB", originalIndexedDb);
  else delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
});

test("reads and writes share one open handle while it lives", async () => {
  const store = createKvStore("infraternal-test", "test storage");
  await store.write("pin", 1);
  expect(await store.read<number>("pin")).toBe(1);
  expect(await store.read<number>("pin")).toBe(1);
  expect(handles.length).toBe(1);
});

test("a handle the browser closes is forgotten: the next read opens again and finds nothing stored", async () => {
  const store = createKvStore("infraternal-test", "test storage");
  await store.write("pin", 1);
  handles[0]!.closed = true;
  handles[0]!.onclose?.();
  expect(await store.read("pin")).toBeUndefined();
  expect(handles.length).toBe(2);
});

test("a versionchange closes the handle and forgets it, so the next read opens again", async () => {
  const store = createKvStore("infraternal-test", "test storage");
  await store.write("pin", 1);
  handles[0]!.onversionchange?.();
  expect(handles[0]!.closed).toBe(true);
  expect(await store.read("pin")).toBeUndefined();
  expect(handles.length).toBe(2);
  // The fresh handle is cached in turn.
  await store.write("pin", 2);
  expect(await store.read<number>("pin")).toBe(2);
  expect(handles.length).toBe(2);
});

test("a late close of an old handle does not drop the newer one", async () => {
  const store = createKvStore("infraternal-test", "test storage");
  await store.read("pin");
  const old = handles[0]!;
  old.onversionchange?.();
  await store.write("pin", 3);
  old.onclose?.();
  expect(await store.read<number>("pin")).toBe(3);
  expect(handles.length).toBe(2);
});

test("a failed open rejects with its error and is retried on the next call", async () => {
  const store = createKvStore("infraternal-test", "test storage");
  failNextOpen = new Error("quota");
  await expect(store.read("pin")).rejects.toThrow("quota");
  expect(await store.read("pin")).toBeUndefined();
  expect(handles.length).toBe(1);
});
