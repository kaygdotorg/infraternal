/** The machine list asks only for windows; icons are fetched once per hash, and an arriving icon repaints the list (#146). */
import { expect, test } from "bun:test";
import type { HostEntry } from "../sessions/adapter";
import type { StreamConnection } from "./adapter";
import { Machines, hostPresence } from "./machines";

/** The online Mac fixture shared by the inventory refresh scenarios. */
const host = { id: "mac", name: "Mac", os: "apple", online: true } as HostEntry;
/** One tiny real PNG and its content hash. */
const PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/0xAAAAAASUVORK5CYII=";

test("polls carry only the host; an icon hash is fetched once and its arrival notifies the list", async () => {
  const png = Uint8Array.from(atob(PNG_B64), (c) => c.charCodeAt(0));
  const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", png)), (b) => b.toString(16).padStart(2, "0")).join("");
  const row = { window_id: 7, owner_pid: 42, app_name: "Editor", title: "main.ts", bundle_id: "org.example.editor", app_version: "1.0", layer: 0, frame: [0, 0, 800, 600], on_screen: true, icon: hash };
  const calls: Array<{ action: string; body: Record<string, unknown> }> = [];
  const connection = {
    isWelcomed: true,
    call(action: string, body: Record<string, unknown>) {
      calls.push({ action, body });
      return Promise.resolve(action === "desktop.icon" ? { png: PNG_B64 } : { windows: [row] });
    },
    /** The inventory test starts after the connection has already welcomed the browser. */
    onWelcome() { return () => undefined; },
  } as unknown as StreamConnection;
  const priorWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "window", { value: globalThis, configurable: true });
  try {
    const machines = new Machines(connection, () => [host]);
    let changes = 0;
    machines.onChange(() => { changes++; });
    await machines.refresh(host);
    await machines.refresh(host);
    expect(calls.map((call) => call.body)).toEqual([{ host_id: "mac" }, { host_id: "mac" }]);
    expect(machines.state("mac")?.inventory?.windows[0]?.iconHash).toBe(hash);
    const before = changes;
    await machines.icons.load("mac", hash);
    await machines.icons.load("mac", hash);
    expect(calls.filter((call) => call.action === "desktop.icon")).toEqual([{ action: "desktop.icon", body: { host_id: "mac", sha256: hash } }]);
    expect(changes).toBe(before + 1);
    machines.dispose();
  } finally {
    if (priorWindow) Object.defineProperty(globalThis, "window", priorWindow);
    else Reflect.deleteProperty(globalThis, "window");
  }
});

/** A Mac enrolled without the server's direct address can never answer, so it is never asked (#146, D349). */
test("a machine without a direct address is not asked for windows", async () => {
  const calls: string[] = [];
  const connection = {
    isWelcomed: true,
    call(action: string) { calls.push(action); return Promise.resolve({ windows: [] }); },
    /** Already welcomed, as in the scenario above. */
    onWelcome() { return () => undefined; },
  } as unknown as StreamConnection;
  const priorWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "window", { value: globalThis, configurable: true });
  try {
    const old = { ...host, direct: false } as HostEntry;
    const machines = new Machines(connection, () => [old]);
    await machines.refresh(old);
    machines.refreshAll();
    await Promise.resolve();
    expect(calls).toEqual([]);
    expect(machines.state("mac")).toBeUndefined();
    machines.dispose();
  } finally {
    if (priorWindow) Object.defineProperty(globalThis, "window", priorWindow);
    else Reflect.deleteProperty(globalThis, "window");
  }
});

/** The version that names a System Settings pane comes from the Mac's own facts, asked once and only when needed (#580). */
test("a Mac's version is read from its facts once, and the list repaints when it is known", async () => {
  const calls: Array<{ action: string; body: Record<string, unknown> }> = [];
  const answers: Record<string, () => Promise<Record<string, unknown>>> = {
    mac: () => Promise.resolve({ os: "macOS", version: "27.2.1" }),
    other: () => Promise.resolve({ os: "Debian GNU/Linux", version: "13" }),
    away: () => Promise.reject(new Error("host offline")),
  };
  const connection = {
    isWelcomed: true,
    call(action: string, body: Record<string, unknown>) {
      calls.push({ action, body });
      return answers[String(body.host_id)]!();
    },
    onWelcome() { return () => undefined; },
  } as unknown as StreamConnection;
  const machines = new Machines(connection, () => [host]);
  let changes = 0;
  machines.onChange(() => { changes++; });
  expect(calls).toHaveLength(0);
  expect(machines.macosMajor("mac")).toBeUndefined();
  expect(machines.macosMajor("mac")).toBeUndefined();
  await Bun.sleep(0);
  expect(machines.macosMajor("mac")).toBe(27);
  expect(changes).toBe(1);
  for (const id of ["other", "away"]) {
    expect(machines.macosMajor(id)).toBeUndefined();
    await Bun.sleep(0);
    // A machine that cannot say is not asked again at once.
    expect(machines.macosMajor(id)).toBeUndefined();
  }
  expect(calls).toEqual(["mac", "other", "away"].map((id) => ({ action: "remote.host.facts", body: { host_id: id } })));
  expect(changes).toBe(1);
});

test("hostPresence reports a change of online state or last-seen stamp, and nothing while the host is not listed", () => {
  const hosts: HostEntry[] = [{ id: "mac", name: "studio", online: true, lastSeen: 10 } as HostEntry];
  const listeners = new Set<() => void>();
  const sessions = { hosts: () => hosts, onChange: (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; } };
  const seen: Array<[boolean, number | undefined]> = [];
  const stop = hostPresence(sessions, "mac", (h) => seen.push([h.online, h.seen]));
  const tick = (): void => { for (const l of [...listeners]) l(); };
  tick();
  hosts[0] = { ...hosts[0]!, online: false };
  tick(); tick();
  hosts[0] = { ...hosts[0]!, online: true };
  tick();
  hosts[0] = { ...hosts[0]!, lastSeen: 99 };
  tick();
  hosts.length = 0;
  tick();
  expect(seen).toEqual([[false, 10], [true, 10], [true, 99]]);
  stop();
  expect(listeners.size).toBe(0);
});
