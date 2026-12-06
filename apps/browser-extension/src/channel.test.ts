// SPDX-License-Identifier: AGPL-3.0-only
/** The isolated content script receives real buffers made in the product's realm. */
import { expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import { isMuxBuffer } from "./channel";

test("validate cross-realm binary frames without accepting spoofed objects", () => {
  const frame: unknown = runInNewContext("new ArrayBuffer(16)");
  expect(isMuxBuffer(frame)).toBe(true);
  expect(isMuxBuffer({ byteLength: 16, [Symbol.toStringTag]: "ArrayBuffer" })).toBe(false);
  expect(isMuxBuffer(new ArrayBuffer(0))).toBe(false);
});
