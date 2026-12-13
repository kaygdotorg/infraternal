// SPDX-License-Identifier: AGPL-3.0-only
/** Pins the approval card's question when a request names no computer: "this device", not "this host" (D469 as amended, #955). */
import { expect, test } from "bun:test";
import { describeAction } from "./people-command.on-demand";

test("a request without a name asks about this device", () => {
  expect(describeAction({ kind: "remote.host.remove" } as never)).toBe("Remove this device?");
  expect(describeAction({ kind: "remote.host.promote" } as never)).toBe("Move this device to the system service?");
  expect(describeAction({ kind: "mesh.node.delete" } as never)).toBe("Remove this device from Mesh?");
});

test("a named request uses the name", () => {
  expect(describeAction({ kind: "remote.host.remove", host: "build-01" } as never)).toBe("Remove build-01?");
});
