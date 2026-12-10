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

test("a terminal open names its host and may name a session to attach (#784 U7a)", () => {
  const id = "p".repeat(43);
  const ticket = "t".repeat(43);
  const host = "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c";
  const session = "6a5b4c3d-2e1f-4a0b-8c9d-0e1f2a3b4c5d";
  expect(readRequest({ type: "open", id, ticket, host })).toEqual({ type: "open", id, ticket, host });
  expect(readRequest({ type: "open", id, ticket, host, session })).toEqual({ type: "open", id, ticket, host, session });
  expect(requestLane({ type: "open", id, ticket, host })).toBe("terminal");
  // A host is required; anything that is not a lower-case UUID is refused, so nothing odd reaches a URL or a body.
  for (const bad of [
    { type: "open", id, ticket },
    { type: "open", id, ticket, host: "not-a-host" },
    { type: "open", id, ticket, host: host.toUpperCase() },
    { type: "open", id, ticket, host, session: "x" },
    { type: "open", id, ticket, host: `${host}/../pin` },
  ]) {
    expect(readRequest(bad)).toBeUndefined();
  }
});
