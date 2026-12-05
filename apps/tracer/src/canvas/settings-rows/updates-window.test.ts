// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Updates window in the product's Settings (#211, #568, #686). A window with nothing to show is hidden, and this one is filled by the
 * live update source, which the product registers only when the server answers this person (its owner). The window must come and go with
 * that source.
 */
import { expect, test } from "bun:test";
import { setUpdatesSource, type UpdatesSource } from "../updates/source";
import { spotBySection } from "./model";
import { createProductRows } from "./product-source";

test("Settings › Machines › Updates appears with the live update source and goes with it", () => {
  const owner = createProductRows(() => true);
  const member = createProductRows(() => false);
  const shown = (rows: typeof owner): boolean => spotBySection(rows.map(), "machines-updates") !== undefined;
  expect(shown(owner)).toBe(false);
  // The map only asks whether a source is there; the window's body is what calls it.
  setUpdatesSource({} as UpdatesSource);
  try {
    expect(shown(owner)).toBe(true);
    expect(shown(member)).toBe(false);
  } finally {
    setUpdatesSource(undefined);
  }
  expect(shown(owner)).toBe(false);
});
