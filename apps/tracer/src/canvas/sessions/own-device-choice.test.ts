// SPDX-License-Identifier: AGPL-3.0-only
/** The person's pick of the server's computer is kept per account, as an installation ID only (§7.4). */
import { expect, test } from "bun:test";
import { ownDeviceKey } from "../../account-storage";
import { ownDeviceChoice } from "./own-device-choice";

/** A device's installation ID. */
const ID = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";

/** A Storage stand-in over a Map. */
function memoryStorage(seed: Record<string, string> = {}) {
  const map = new Map(Object.entries(seed));
  return { map, area: { getItem: (key: string) => map.get(key) ?? null, setItem: (key: string, value: string) => { map.set(key, value); }, removeItem: (key: string) => { map.delete(key); } } };
}

test("a choice is kept under the account's key and read back by the next page", () => {
  const { map, area } = memoryStorage();
  ownDeviceChoice("acct-1", () => area).set(ID);
  expect(map.get(ownDeviceKey("acct-1"))).toBe(ID);
  expect(ownDeviceChoice("acct-1", () => area).get()).toBe(ID);
  // Another account sharing the browser has its own.
  expect(ownDeviceChoice("acct-2", () => area).get()).toBeUndefined();
});

test("clearing removes the stored choice, and anything that isn't an installation ID is never read or kept", () => {
  const { map, area } = memoryStorage({ [ownDeviceKey("acct-1")]: "atlas" });
  const choice = ownDeviceChoice("acct-1", () => area);
  expect(choice.get()).toBeUndefined();
  choice.set("embedded");
  expect(choice.get()).toBeUndefined();
  expect(map.has(ownDeviceKey("acct-1"))).toBe(false);
  choice.set(ID);
  choice.set(undefined);
  expect(map.has(ownDeviceKey("acct-1"))).toBe(false);
});

test("a storage that refuses keeps the choice for this page only", () => {
  const refusing = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); }, removeItem: () => { throw new Error("denied"); } };
  const choice = ownDeviceChoice("acct-1", () => refusing);
  expect(choice.get()).toBeUndefined();
  choice.set(ID);
  expect(choice.get()).toBe(ID);
});
