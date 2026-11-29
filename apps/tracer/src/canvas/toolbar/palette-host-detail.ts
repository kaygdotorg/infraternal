// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Distinguishing details for host rows in the command palette (#628).
 *
 * When a machine is enrolled more than once, several palette rows share the same hostname. This module turns each
 * host's observable facts — online/offline state, last seen or enrollment time, OS, and install mode (user/system) —
 * into a concise, front-loaded hint that stays readable at phone width. A short ID prefix is appended only as a last
 * resort when two same-named rows would still read identically after all human-recognisable facts.
 */
import { hostPlatformName } from "../../../../../packages/ui/src/host-icons";
import type { HostEntry } from "../sessions/adapter";

/** Computed distinguishing line for one host row in a palette list. */
export interface HostRowDetail {
  /** Human-readable metadata joined by middots, front-loaded with connection state. */
  detail: string;
  /** True when another host in the same list shares this host's display name. */
  duplicated: boolean;
}

/**
 * Formats a Unix timestamp (seconds) as a compact relative age ("<1m ago", "5m ago", "2h ago", "3d ago").
 * Compact units keep the secondary line on one row at 393 px phone width and avoid filler words (COPY.md).
 */
export function formatShortAgo(unixSeconds: number, nowMs: number = Date.now()): string {
  const deltaSeconds = Math.max(0, Math.floor(nowMs / 1000) - Math.floor(unixSeconds));
  if (deltaSeconds < 60) return "<1m ago";
  const minutes = Math.floor(deltaSeconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

/** Returns a plain OS label for `host`, reusing the shared platform names before falling back to a raw label. */
export function hostOsLabel(host: Pick<HostEntry, "os" | "osLabel">): string | undefined {
  const known = hostPlatformName(host.os);
  if (known) return known;
  const raw = host.osLabel?.trim();
  return raw || undefined;
}

/** Returns the plain install-mode label for `host` (`user`, `system`, or `device`), or `undefined` when unknown. */
export function hostModeLabel(host: Pick<HostEntry, "id" | "mode" | "user" | "device">): string | undefined {
  if (host.device) return "device";
  if (host.mode === "rootless") return "user";
  if (host.mode === "rootful") return "system";
  // Older servers omit `mode` on remote rows; `user === "root"` still identifies a system install.
  if (host.id !== "embedded" && host.user === "root") return "system";
  return undefined;
}

/**
 * Returns the shortest hyphen-free prefix of each ID in `ids` (at least 6 characters) that distinguishes every ID in
 * the colliding group. Used only when human-recognisable facts still leave duplicate rows identical.
 */
function uniqueShortIds(ids: readonly string[]): Map<string, string> {
  const stripped = ids.map((id) => ({ id, raw: id.replaceAll("-", "") }));
  let length = 6;
  const maxLen = Math.max(6, ...stripped.map((item) => item.raw.length));
  while (length < maxLen) {
    const seen = new Set(stripped.map((item) => item.raw.slice(0, length)));
    if (seen.size === stripped.length) break;
    length += 2;
  }
  return new Map(stripped.map((item) => [item.id, item.raw.slice(0, length)]));
}

/**
 * Builds distinguishing details for every host in `hosts`, keyed by host ID.
 *
 * Facts are ordered for fast scanning on narrow screens: connection state (`online` / `offline`), relative time
 * (`seen <age>` or `added <age>`), OS, and mode (`user` / `system` / `device`). A short ID prefix is appended only to
 * rows that still collide with a same-named sibling after those facts.
 */
export function hostRowDetails(hosts: readonly HostEntry[], nowMs: number = Date.now()): Map<string, HostRowDetail> {
  const nameCounts = new Map<string, number>();
  for (const host of hosts) nameCounts.set(host.name, (nameCounts.get(host.name) ?? 0) + 1);

  const baseParts = new Map<string, string[]>();
  const buckets = new Map<string, HostEntry[]>();

  for (const host of hosts) {
    const duplicated = (nameCounts.get(host.name) ?? 0) > 1;
    const parts: string[] = [];
    if (host.device) parts.push("device");
    if (host.online === true) parts.push("online");
    else if (host.online === false) parts.push("offline");

    if (host.online === false) {
      if (host.lastSeen !== undefined) parts.push(`seen ${formatShortAgo(host.lastSeen, nowMs)}`);
      else if (host.addedAt !== undefined) parts.push(`added ${formatShortAgo(host.addedAt, nowMs)}`);
    } else if (duplicated && host.addedAt !== undefined) {
      parts.push(`added ${formatShortAgo(host.addedAt, nowMs)}`);
    }

    const os = hostOsLabel(host);
    if (os) parts.push(os);
    if (!host.device) {
      const mode = hostModeLabel(host);
      if (mode) parts.push(mode);
    }

    baseParts.set(host.id, parts);
    const key = `${host.name}\0${parts.join(" · ")}`;
    const group = buckets.get(key);
    if (group) group.push(host);
    else buckets.set(key, [host]);
  }

  // Last resort: append a short ID prefix only for rows that still read identically to a same-named sibling.
  for (const group of buckets.values()) {
    if (group.length < 2) continue;
    const suffixes = uniqueShortIds(group.map((host) => host.id));
    for (const host of group) {
      const shortId = suffixes.get(host.id);
      if (shortId) baseParts.get(host.id)?.push(shortId);
    }
  }

  const out = new Map<string, HostRowDetail>();
  for (const host of hosts) {
    out.set(host.id, {
      detail: (baseParts.get(host.id) ?? []).join(" · "),
      duplicated: (nameCounts.get(host.name) ?? 0) > 1,
    });
  }
  return out;
}
