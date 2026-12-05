// SPDX-License-Identifier: AGPL-3.0-only
/** The Mesh test double refuses what the server refuses: a removal or starter change without the receipt of its review (#686). */
import { expect, test } from "bun:test";
import { FakeMeshServer, seedMesh } from "./mesh-server";

/** A double with the rule pages on and one rule, build-01 to nix-cache. */
const server = (): FakeMeshServer => {
  const fake = new FakeMeshServer(seedMesh([{ id: "g1", from: "build-01", to: "nix-cache" }]), "ready");
  fake.includeRules = true;
  return fake;
};
/** The name the double derives for that rule. */
const NAME = "build-01-to-nix-cache";

test("a delete without the receipt of its review is a conflict, and the receipt of another rule does not fit", async () => {
  const fake = server();
  await expect(fake.call("mesh.grant.delete", { name: NAME })).rejects.toMatchObject({ reason: "conflict" });
  await expect(fake.call("mesh.grant.delete", { name: NAME, review: "fixture:1:other" })).rejects.toMatchObject({ reason: "conflict" });
  expect(fake.calls.at(-1)?.action).toBe("mesh.grant.delete");
});

test("a delete with the receipt from the first preview page succeeds", async () => {
  const fake = server();
  const first = await fake.call("mesh.rule.preview", { change: { operation: "remove", name: NAME } }) as { review?: string };
  expect(first.review).toBeString();
  await fake.call("mesh.grant.delete", { name: NAME, review: first.review });
  await expect(fake.call("mesh.rule.preview", { change: { operation: "remove", name: NAME } })).rejects.toMatchObject({ reason: "not found" });
});

test("a later review page needs the receipt as its continuation", async () => {
  const fake = server();
  fake.removalReviewPairs = 20;
  const first = await fake.call("mesh.rule.preview", { change: { operation: "remove", name: NAME } }) as { review: string; next_cursor: unknown };
  const change = { operation: "remove", name: NAME };
  await expect(fake.call("mesh.rule.preview", { change, cursor: first.next_cursor })).rejects.toMatchObject({ reason: "invalid input" });
  await expect(fake.call("mesh.rule.preview", { change, cursor: first.next_cursor, continuation: "wrong" })).rejects.toMatchObject({ reason: "conflict" });
  const second = await fake.call("mesh.rule.preview", { change, cursor: first.next_cursor, continuation: first.review }) as { review?: string };
  expect(second.review, "only the first page carries the receipt").toBeUndefined();
});

test("a starter change without the receipt of its preview is a conflict", async () => {
  const fake = server();
  const page = await fake.call("mesh.default.preview", { default_policy: "Allow" }) as { revision: number; review: string };
  await expect(fake.call("mesh.default.set", { default_policy: "Allow", expected_revision: page.revision })).rejects.toMatchObject({ reason: "conflict" });
  await fake.call("mesh.default.set", { default_policy: "Allow", expected_revision: page.revision, review: page.review });
});
