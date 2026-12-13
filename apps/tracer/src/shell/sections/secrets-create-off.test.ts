// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets list's words when vaults cannot be made yet (#830 S2): until the tab signs creates, the production source has
 * no New vault and says why, and the list shows that sentence instead of a button that would only end in a refusal. No DOM is
 * built here; the line the list draws comes from `vaultListNote`, which these tests read.
 */
import { expect, test } from "bun:test";
import { CREATE_OFF } from "./secrets-source";

// The section's modules read `matchMedia` when they load (the shared pointer check); this test has no page, so it answers "no match".
(globalThis as { matchMedia?: unknown }).matchMedia ??= () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
const { vaultListNote } = await import("./secrets.on-demand");

test("an empty list with creates off says there are no vaults and why none can be made (#830 S2)", () => {
  expect(vaultListNote(0, { createOff: CREATE_OFF })).toBe("No vaults yet. Creating vaults is turned off until this build is finished.");
});

test("a list with vaults and creates off says why New vault is missing, above the rows", () => {
  expect(vaultListNote(2, { createOff: CREATE_OFF })).toBe(CREATE_OFF);
});

test("a source that can make vaults shows only the empty line, whatever createOff says", () => {
  const createVault = async () => "vault";
  expect(vaultListNote(0, { createVault })).toBe("No vaults yet.");
  expect(vaultListNote(3, { createVault })).toBe("");
  expect(vaultListNote(0, { createVault, createOff: CREATE_OFF })).toBe("No vaults yet.");
});

test("a source that cannot make vaults for no reason it gives shows no sentence of its own", () => {
  expect(vaultListNote(0, {})).toBe("No vaults yet.");
  expect(vaultListNote(1, {})).toBe("");
});

test("the sentence says neither host nor machine, and has no middle dot", () => {
  expect(CREATE_OFF).not.toMatch(/host|machine|\u00b7/i);
});
