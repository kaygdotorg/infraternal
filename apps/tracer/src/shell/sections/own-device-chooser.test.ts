// SPDX-License-Identifier: AGPL-3.0-only
/** The chooser for the server's computer lists devices by ID, tells same-named ones apart, and can take the pick back. */
import { expect, test } from "bun:test";
import type { HostEntry } from "../../canvas/sessions/adapter";
import type { TerminalServices } from "./console-terminal";
import type { OwnDeviceServices } from "./own-device-chooser";

/** The page's own matchMedia, put back after the module loads with a stand-in (its DOM helpers read it at load). */
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false, addEventListener() {} })) as unknown as typeof matchMedia;
const { ownDeviceGroups } = await import("./own-device-chooser");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

/** A device named like the server. */
const A = "0b9f8c2e-4a51-4f0e-9d3a-6c1e2b7a8f10";
/** A second device with that name. */
const B = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";
/** A device still being set up. */
const P = "5b0f9a52-61d2-4f37-9a43-2f7c0d4e8a11";

/** Console services over a fixed list of rows. */
function services(hosts: HostEntry[]): TerminalServices {
  return { sessions: { hosts: () => hosts }, inventory: { list: () => [] } } as unknown as TerminalServices;
}

/** The chooser's view of the choice. */
function own(chosen?: string): OwnDeviceServices {
  return { name: "atlas", get: () => chosen, choose: () => true };
}

test("every device that can open terminals is offered by ID; the built-in row, pending devices and phones are not", () => {
  const groups = ownDeviceGroups(services([
    { id: "embedded", name: "atlas" }, { id: A, name: "atlas", user: "kayg" }, { id: B, name: "atlas", user: "ops" },
    { id: P, name: "new-one", state: "pending" },
  ]), own());
  expect(groups.map((group) => group.id)).toEqual(["devices"]);
  expect(groups[0]!.heading).toBe("The device on atlas");
  // Two devices share the server's name: the login tells them apart, and each row is its own ID.
  expect(groups[0]!.items.map((item) => [item.id, item.title])).toEqual([[A, "kayg@atlas"], [B, "ops@atlas"]]);
});

test("the chosen device says so, and \"None of these\" takes the choice back", () => {
  const groups = ownDeviceGroups(services([{ id: A, name: "atlas" }, { id: B, name: "studio" }]), own(B));
  expect(groups[0]!.items.map((item) => item.trailing)).toEqual([undefined, "Chosen"]);
  expect(groups[1]!.items.map((item) => item.title)).toEqual(["None of these"]);
});

test("with no device yet, the list says how to get one", () => {
  const groups = ownDeviceGroups(services([{ id: "embedded", name: "atlas" }]), own());
  expect(groups[0]!.items).toEqual([]);
  expect(groups[0]!.empty).toBe("No devices yet. Set one up on atlas first.");
});

test("two devices with the same name and login say the start of their ID; a label of its own says none", () => {
  const groups = ownDeviceGroups(services([
    { id: A, name: "atlas", user: "ops" }, { id: B, name: "atlas", user: "ops" }, { id: P, name: "studio", user: "ops" },
  ]), own());
  expect(groups[0]!.items.map((item) => [item.title, item.detail])).toEqual([
    ["ops@atlas", "Device ID 0b9f8c2e"], ["ops@atlas", "Device ID 7c1d2e3f"], ["studio", undefined],
  ]);
});

test("IDs that start alike are shown long enough to differ, within the rows that share a label", () => {
  const near = "0b9f8c2e-4a51-4f0e-9d3a-000000000001";
  const groups = ownDeviceGroups(services([
    { id: A, name: "atlas", user: "ops" }, { id: near, name: "atlas", user: "ops" },
    { id: B, name: "studio", user: "ops" }, { id: P, name: "studio", user: "ops" },
  ]), own());
  // A and near share their first 20 hex digits, so 21 tell them apart; B and P differ at once, so they keep 8.
  expect(groups[0]!.items.map((item) => item.detail)).toEqual([
    "Device ID 0b9f8c2e4a514f0e9d3a6", "Device ID 0b9f8c2e4a514f0e9d3a0",
    "Device ID 7c1d2e3f", "Device ID 5b0f9a52",
  ]);
});
