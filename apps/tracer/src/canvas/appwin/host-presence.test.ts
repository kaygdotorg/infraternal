// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `hostPresence` (appwin/machines.ts) tells a Screen window when its machine goes offline or comes back (#580), so a
 * session whose machine restarted ends instead of staying "live". Kept from the canvas machines test, which the shell
 * port removed (J1916 merge of 3fe988bdf).
 */
import { expect, test } from "bun:test";
import type { HostEntry } from "../sessions/adapter";
import { hostPresence } from "./machines";

test("hostPresence reports a change of online state, and nothing while the host is not listed", () => {
  const hosts: HostEntry[] = [{ id: "mac", name: "studio", online: true } as HostEntry];
  const listeners = new Set<() => void>();
  const sessions = { hosts: () => hosts, onChange: (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; } };
  const seen: boolean[] = [];
  const stop = hostPresence(sessions, "mac", (h) => seen.push(h.online));
  const tick = (): void => { for (const l of [...listeners]) l(); };
  tick();
  hosts[0] = { ...hosts[0]!, online: false };
  tick(); tick();
  hosts[0] = { ...hosts[0]!, online: true };
  tick();
  hosts.length = 0;
  tick();
  expect(seen).toEqual([false, true]);
  stop();
  expect(listeners.size).toBe(0);
});
