// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The stopgap vault list over `owner_list` (#830, pending Q-C): it is available only when a storing host answers, it lists
 * every storing host's vaults, and it refuses to choose a host for a new vault when more than one could take it.
 */
import { expect, test } from "bun:test";
import { createHostsDouble, fakeWriteKey, keyShortForm } from "../../../test/secrets-host-double";
import { SecretsMessage } from "./secrets-source";
import { createConnectionTransport } from "./secrets-transport";
import { CHOOSE_HOST, NO_STORAGE, createOwnerListSource } from "./secrets-vault-list";

/** A stopgap list over double hosts. */
function listOver(names: string[], options: Parameters<typeof createHostsDouble>[1] = {}) {
  const double = createHostsDouble(names, options);
  return { double, list: createOwnerListSource(createConnectionTransport(double.call), () => names) };
}

test("available only when a storing host answers: none, a silent one, or one with the role off say no", async () => {
  expect(await listOver([]).list.available()).toBe(false);
  expect(await listOver(["a"], { silent: ["a"] }).list.available()).toBe(false);
  expect(await listOver(["a"], { notStoring: ["a"] }).list.available()).toBe(false);
  expect(await listOver(["a", "b"], { notStoring: ["a"] }).list.available()).toBe(true);
});

test("one storing host takes a new vault; none is refused in the person's words", async () => {
  expect(await listOver(["a", "b"], { notStoring: ["a"] }).list.storageHost()).toBe("b");
  await expect(listOver(["a"], { notStoring: ["a"] }).list.storageHost()).rejects.toThrow(NO_STORAGE);
});

test("two storing hosts: a new vault is refused, not given to the first one (choosing a host is not built)", async () => {
  const { list } = listOver(["a", "b", "c"], { notStoring: ["b"] });
  const refused = await list.storageHost().then(() => undefined, (error: unknown) => error);
  expect(refused).toBeInstanceOf(SecretsMessage);
  expect((refused as Error).message).toBe(CHOOSE_HOST);
});

test("the list names every storing host's vaults with the host that keeps each", async () => {
  const { double, list } = listOver(["a", "b"]);
  const id = (n: number) => `vault_${String(n).padStart(32, "0")}`;
  double.hosts.get("a")!.vaults.set(id(1), { envelope: JSON.stringify({ generation: 3 }), writePublicKey: fakeWriteKey("k1"), wrap: "w1" });
  double.hosts.get("b")!.vaults.set(id(2), { envelope: JSON.stringify({ generation: 1 }), writePublicKey: fakeWriteKey("k2"), wrap: "w2" });
  expect(await list.list()).toEqual([
    { vault_id: id(1), host_id: "a", generation: 3, wrap: "w1", write_key_sha256: keyShortForm(fakeWriteKey("k1")) },
    { vault_id: id(2), host_id: "b", generation: 1, wrap: "w2", write_key_sha256: keyShortForm(fakeWriteKey("k2")) },
  ]);
});

test("a vault id that two hosts list comes back once, marked, never as two entries (#830, re-review P2-1)", async () => {
  const { double, list } = listOver(["a", "b"]);
  const id = `vault_${"1".padStart(32, "0")}`;
  for (const host of ["a", "b"]) double.hosts.get(host)!.vaults.set(id, { envelope: JSON.stringify({ generation: 3 }), writePublicKey: fakeWriteKey("k"), wrap: "w" });
  expect(await list.list()).toEqual([{ vault_id: id, host_id: "a", generation: 3, wrap: "w", write_key_sha256: keyShortForm(fakeWriteKey("k")), onSeveralHosts: true }]);
});
