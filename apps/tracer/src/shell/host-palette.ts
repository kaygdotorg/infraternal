// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The palette rows that act on a host: "Open shell on <host>", "Remove host: <host>" (also for a phone or tablet that was added as a device),
 * "Allow full access on <host>" for a rootless host (#824) and "Forget <host>" for a retirement that never completed. Rows are computed each time the palette opens, so a host that appears or goes
 * is there at once. Where several hosts share a name, each row carries the facts that tell them apart (`hostRowDetails`, #628).
 */
import type { PaletteEntry } from "../core-screen";
import type { HostEntry } from "../canvas/sessions/adapter";
import { hostRowDetails } from "../canvas/toolbar/palette-host-detail";
import { ICON } from "../canvas/views/icons";
import { ICON_KEY } from "../../../../packages/ui/src/icons";
import { canRaise } from "../canvas/sessions/privilege-hosts";
import type { WindowPlacement } from "./registry";

/** What the rows need from the app: the hosts and devices it lists, the removal flow, and a way to open a new shell. */
export interface HostPaletteServices {
  sessions: { hosts(): readonly HostEntry[]; devices?(): readonly HostEntry[] };
  /** The removal flow. `label()` is undefined where the account cannot manage hosts. */
  removal?: HostRemovalFlow | undefined;
  openShell(hostId: string, where: WindowPlacement): void;
  /** Opens the "Full access" window for a host (#824). Absent: the account can't raise hosts and no row is offered. */
  openAccess?: { canManage(): boolean; open(hostId: string): void };
}

/** The removal calls the rows use. */
interface HostRemovalFlow {
  label(): string | undefined;
  forget?(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void): void;
  remove(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void): unknown;
}

/** Builds the rows for the hosts and devices the app lists now. */
export function hostPaletteEntries({ sessions, removal, openShell, openAccess }: HostPaletteServices): PaletteEntry[] {
  const out: PaletteEntry[] = [];
  const hosts = sessions.hosts();
  const devices = sessions.devices?.() ?? [];
  const details = hostRowDetails([...hosts, ...devices]);
  const label = removal?.label();
  for (const host of hosts) {
    const info = details.get(host.id);
    if (!host.state) {
      const hint = info?.detail || "terminal, ssh, console";
      out.push({
        group: "Console", glyph: "›_", icon: ICON.terminal, label: `Open shell on ${host.name}`, hint,
        search: `terminal ssh console ${hint}`, action: `canvas:open:${host.id}`,
        ...(info?.duplicated ? { detail: true } : {}), open: (where) => openShell(host.id, where),
      });
    }
    if (host.state) {
      const canForget = Boolean(!host.serverAgent && label && removal?.forget);
      const base = host.state === "pending" ? "removal pending, access revoked" : canForget ? "unreachable" : "removed, unreachable, cleanup stopped";
      if (canForget) {
        out.push({
          group: "Devices", glyph: "×", label: `Forget ${host.name}`, action: `canvas:forgethost:${host.id}`,
          hint: info?.duplicated && info.detail ? `${base}, ${info.detail}` : base, ...(info?.duplicated ? { detail: true } : {}),
          open: () => removal!.forget!(host.id, host.name, null),
        });
      }
    } else if (host.id !== "embedded" && !host.serverAgent && label) {
      const hint = info?.detail || "revoke access, uninstall";
      out.push({
        group: "Devices", glyph: "×", label: `${label}: ${host.name}`, hint, search: `revoke access uninstall ${hint}`,
        action: `canvas:removehost:${host.id}`, detail: true, open: () => { removal!.remove(host.id, host.name, null); },
      });
    }
    // Found by typing, like every action (D376: "in search").
    if (openAccess && canRaise(host, openAccess.canManage())) {
      out.push({
        group: "Devices", glyph: "✓", icon: ICON_KEY, label: `Allow full access on ${host.name}`, hint: info?.detail || "device, privileged access",
        search: "root sudo privileged access upgrade", action: `canvas:access:${host.id}`, queryOnly: true, open: () => openAccess.open(host.id),
      });
    }
  }
  if (label) {
    for (const device of devices) {
      const hint = details.get(device.id)?.detail || "device, revoke access";
      out.push({
        group: "Devices", glyph: "×", label: `${label}: ${device.name}`, hint, search: `device revoke access ${hint}`,
        action: `canvas:removehost:${device.id}`, detail: true, open: () => { removal!.remove(device.id, device.name, null); },
      });
    }
  }
  return out;
}
