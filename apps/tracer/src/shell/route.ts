// SPDX-License-Identifier: AGPL-3.0-only
/** The pure codec for browser addresses. A route asks for a view through its existing adapter. */
import type { WindowRegistry, WindowRoute, WindowTarget } from "./registry";

/** An address can name a section, a window within a section, or a saved workspace. */
export type ShellAddress = { section: string; target?: WindowTarget } | { workspace: string; slot?: string };

/** Matches an exact static suffix and optionally one stable resource ID. */
export function suffixRoute(prefix: readonly string[], ref: "none" | "required" | "optional" = "none"): WindowRoute {
  return {
    format: (value) => ref !== "none" && value ? [...prefix, value] : prefix,
    parse(parts) {
      if (!prefix.every((part, index) => parts[index] === part)) return undefined;
      if (parts.length === prefix.length && ref !== "required") return "";
      if (parts.length === prefix.length + 1 && ref !== "none") return parts[prefix.length] || undefined;
      return undefined;
    },
  };
}

/** Writes an address using one encoding pass per segment. Undefined marks an unavailable or transient target. */
export function formatAddress(registry: WindowRegistry, address: ShellAddress): string | undefined {
  if ("workspace" in address) {
    const base = `#/workspaces/${encodeURIComponent(address.workspace)}`;
    return address.slot ? `${base}/window/${encodeURIComponent(address.slot)}` : base;
  }
  const base = `#/${encodeURIComponent(address.section)}`;
  if (!address.target) return base;
  const route = registry.get(address.target)?.route;
  if (!route || address.section !== address.target.section) return undefined;
  const parts = route.format(address.target.ref);
  if (route.parse(parts) !== address.target.ref) return undefined;
  return parts.length ? `${base}/${parts.map(encodeURIComponent).join("/")}` : base;
}

/** Reads a complete hash, rejecting malformed segments and ambiguous route registrations. */
export function parseAddress(registry: WindowRegistry, hash: string): ShellAddress | undefined {
  if (!hash.startsWith("#/")) return undefined;
  let parts: string[];
  try { parts = hash.slice(2).split("/").map(decodeURIComponent); }
  catch { return undefined; }
  const [section, ...suffix] = parts;
  if (!section || suffix.some((part) => !part)) return undefined;
  if (section === "workspaces") {
    const [workspace, window, slot] = suffix;
    if (suffix.length === 1 && workspace) return { workspace };
    if (suffix.length === 3 && workspace && window === "window" && slot) return { workspace, slot };
    return undefined;
  }
  const definitions = registry.inSection(section);
  if (definitions.length === 0) return undefined;
  let target: WindowTarget | undefined;
  for (const definition of definitions) {
    const ref = definition.route?.parse(suffix);
    if (ref === undefined) continue;
    if (target) return undefined;
    target = { section, kind: definition.kind, ref };
  }
  if (target) return { section, target };
  return suffix.length ? undefined : { section };
}
