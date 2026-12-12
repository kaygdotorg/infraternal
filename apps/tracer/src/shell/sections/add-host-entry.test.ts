// SPDX-License-Identifier: AGPL-3.0-only
/** A host the wizard just added shows "Allow full access" without waiting for a reload (#824). */
import { describe, expect, test } from "bun:test";
import type { EnrolledHost } from "../../canvas/addhost/service";
import { canRaise } from "../../canvas/sessions/privilege-hosts";
import { enrolledEntry, registerAddHosts } from "./add-host.on-demand";
import type { WindowRegistry } from "../registry";

/** The id the server gave the added host. */
const ID = "14326102-a78e-4806-b955-365560b7e364";
/** The wizard's result for kayg@127.0.0.1, added rootless or as root. */
const added = (mode: EnrolledHost["mode"]): EnrolledHost => ({ id: "kayg@127.0.0.1", hostId: ID, name: "127.0.0.1", user: "kayg", os: "debian", address: "127.0.0.1", mode });

describe("enrolledEntry", () => {
  test("a host added without root is rootless, so the upgrade is offered at once", () => {
    const entry = enrolledEntry(added("rootless"), ID);
    expect(entry).toEqual({ id: ID, name: "127.0.0.1", os: "debian", mode: "rootless", user: "kayg", address: "127.0.0.1" });
    expect(canRaise({ ...entry, online: true }, true)).toBe(true);
  });

  test("a host added as root is rootful and is never offered the upgrade", () => {
    const entry = enrolledEntry(added("root"), ID);
    expect(entry.mode).toBe("rootful");
    expect(canRaise({ ...entry, online: true }, true)).toBe(false);
  });
});

describe("registerAddHosts", () => {
  test("the window and its place say devices, never hosts (D469 as amended 2026-12-11)", () => {
    const titles: string[] = [];
    const registry = { register: (definition: { title: string }) => { titles.push(definition.title); } } as unknown as WindowRegistry;
    registerAddHosts(registry, {} as Parameters<typeof registerAddHosts>[1]);
    expect(titles).toEqual(["Add devices"]);
  });
});
