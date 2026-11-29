// SPDX-License-Identifier: AGPL-3.0-only
/** Verifies duplicate host rows in the palette stay distinguishable without showing IDs unless needed (#628). */
import { expect, test } from "bun:test";
import { formatShortAgo, hostRowDetails } from "./palette-host-detail";
import { hostEntries, openShellEntries } from "./palette-hosts.on-demand";
import type { Ctx } from "../context";
import type { HostEntry } from "../sessions/adapter";

/** Fixed reference timestamp (Unix seconds) used across relative-age assertions. */
const NOW_S = 1_700_500_000;
/** Fixed reference timestamp (Unix milliseconds) matching {@link NOW_S}. */
const NOW_MS = NOW_S * 1000;

test("formatShortAgo formats compact relative ages without filler", () => {
  expect(formatShortAgo(NOW_S - 10, NOW_MS)).toBe("<1m ago");
  expect(formatShortAgo(NOW_S - 5 * 60, NOW_MS)).toBe("5m ago");
  expect(formatShortAgo(NOW_S - 2 * 3600, NOW_MS)).toBe("2h ago");
  expect(formatShortAgo(NOW_S - 3 * 86400, NOW_MS)).toBe("3d ago");
});

test("duplicate hosts use online/offline, last seen, OS and mode first, and ID suffix only on ties", () => {
  const hosts: HostEntry[] = [
    { id: "11111111-2222-3333-4444-555555555551", name: "infraternal-macos-01-std", online: true, os: "apple", mode: "rootless", addedAt: NOW_S - 300 },
    { id: "22222222-2222-3333-4444-555555555552", name: "infraternal-macos-01-std", online: false, os: "apple", mode: "rootless", lastSeen: NOW_S - 2 * 3600, addedAt: NOW_S - 86400 },
    { id: "33333333-2222-3333-4444-555555555553", name: "infraternal-macos-01-std", online: false, os: "apple", mode: "rootful", lastSeen: NOW_S - 2 * 3600, addedAt: NOW_S - 86400 },
    { id: "44444444-2222-3333-4444-555555555554", name: "infraternal-macos-01-std", online: false, os: "apple", mode: "rootless", addedAt: NOW_S - 3 * 86400 },
    { id: "55555555-2222-3333-4444-555555555555", name: "infraternal-macos-01-std", online: false, os: "apple", mode: "rootless", addedAt: NOW_S - 3 * 86400 },
  ];
  const details = hostRowDetails(hosts, NOW_MS);
  expect(details.get(hosts[0]!.id)?.detail).toBe("online · added 5m ago · macOS · user");
  expect(details.get(hosts[1]!.id)?.detail).toBe("offline · seen 2h ago · macOS · user");
  expect(details.get(hosts[2]!.id)?.detail).toBe("offline · seen 2h ago · macOS · system");
  // Only the two rows whose observable facts match get the last-resort short ID prefix.
  expect(details.get(hosts[3]!.id)?.detail).toBe("offline · added 3d ago · macOS · user · 444444");
  expect(details.get(hosts[4]!.id)?.detail).toBe("offline · added 3d ago · macOS · user · 555555");
});

test("last-resort ID suffix widens when six hex characters collide", () => {
  const hosts: HostEntry[] = [
    { id: "abcdef11-2222-3333-4444-555555555551", name: "dup", online: false },
    { id: "abcdef22-2222-3333-4444-555555555552", name: "dup", online: false },
  ];
  const details = hostRowDetails(hosts, NOW_MS);
  expect(details.get(hosts[0]!.id)?.detail).toBe("offline · abcdef11");
  expect(details.get(hosts[1]!.id)?.detail).toBe("offline · abcdef22");
});

test("hostEntries and openShellEntries preserve stable UUID actions, search keywords and distinct hints", () => {
  const hosts: HostEntry[] = [
    { id: "11111111-2222-3333-4444-555555555551", name: "mac-vm", online: true, os: "apple", mode: "rootless" },
    { id: "22222222-2222-3333-4444-555555555552", name: "mac-vm", online: false, os: "apple", mode: "rootful" },
  ];
  const cx = {
    adapters: {
      sessions: { hosts: () => hosts, devices: () => [] },
      hostRemoval: { label: () => "Remove host" },
    },
    views: new Map(),
  } as unknown as Ctx;

  const removeRows = hostEntries(cx);
  expect(removeRows.map((row) => row.action)).toEqual([
    "canvas:removehost:11111111-2222-3333-4444-555555555551",
    "canvas:removehost:22222222-2222-3333-4444-555555555552",
  ]);
  expect(removeRows.map((row) => row.hint)).toEqual([
    "online · macOS · user",
    "offline · macOS · system",
  ]);
  expect(removeRows[0]?.search).toContain("revoke");
  expect(removeRows[0]?.search).toContain("uninstall");
  expect(removeRows[0]?.detail).toBe(true);

  const shellRows = openShellEntries(cx);
  expect(shellRows.map((row) => row.action)).toEqual([
    "canvas:open:11111111-2222-3333-4444-555555555551",
    "canvas:open:22222222-2222-3333-4444-555555555552",
  ]);
  expect(shellRows.map((row) => row.hint)).toEqual([
    "online · macOS · user",
    "offline · macOS · system",
  ]);
  expect(shellRows[0]?.search).toContain("ssh");
  expect(shellRows[0]?.detail).toBe(true);
});
