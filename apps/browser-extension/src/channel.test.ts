// SPDX-License-Identifier: AGPL-3.0-only
/** The isolated content script receives real buffers made in the product's realm. */
import { expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import { isMuxBuffer, readRequest, requestLane } from "./channel";

test("validate cross-realm binary frames without accepting spoofed objects", () => {
  const frame: unknown = runInNewContext("new ArrayBuffer(16)");
  expect(isMuxBuffer(frame)).toBe(true);
  expect(isMuxBuffer({ byteLength: 16, [Symbol.toStringTag]: "ArrayBuffer" })).toBe(false);
  expect(isMuxBuffer(new ArrayBuffer(0))).toBe(false);
});

test("Disconnect names exactly one profile and travels in the stop lane (#784)", () => {
  const id = "p".repeat(43);
  expect(readRequest({ type: "disconnect", id })).toEqual({ type: "disconnect", id });
  expect(requestLane({ type: "disconnect", id })).toBe("stop");
  for (const bad of [{ type: "disconnect" }, { type: "disconnect", id: "short" }, { type: "disconnect", ids: [id] }]) {
    expect(readRequest(bad)).toBeUndefined();
  }
});
