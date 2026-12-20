// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The passkey refusals in the words of a fresh server (#1073): on "Set up device connections" there is nothing to
 * unlock yet, so every refusal that says "unlock" has a "set up" twin, and every other message stays as it is.
 */
import { expect, test } from "bun:test";
import { NO_PRF, NO_PRF_SETUP, NO_WRAP, NO_WRAP_SETUP, SETUP_REFUSED, UNLOCK_REFUSED, inSetUpWords } from "./authority.on-demand";

test("every unlock refusal turns into its set-up words, and nothing else changes", () => {
  expect(inSetUpWords(UNLOCK_REFUSED)).toBe(SETUP_REFUSED);
  expect(inSetUpWords(NO_PRF)).toBe(NO_PRF_SETUP);
  expect(inSetUpWords(NO_WRAP)).toBe(NO_WRAP_SETUP);
  expect(inSetUpWords("Passkey confirmation was cancelled. Try again.")).toBe("Passkey confirmation was cancelled. Try again.");
  for (const words of [SETUP_REFUSED, NO_PRF_SETUP, NO_WRAP_SETUP]) {
    expect(words).toContain("set up device connections");
    expect(words).not.toContain("unlock");
  }
  // Each twin differs from its unlock sentence only in that verb.
  expect(NO_PRF_SETUP).toBe(NO_PRF.replace("unlock", "set up"));
  expect(NO_WRAP_SETUP).toBe(NO_WRAP.replace("unlock", "set up"));
  expect(SETUP_REFUSED).toBe(UNLOCK_REFUSED.replace("unlock", "set up"));
});
