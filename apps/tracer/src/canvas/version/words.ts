/**
 * Everything the version pill and its panel say, as pure functions of the facts and the update state (#216), so the wording
 * can be tested and read in one place. Plain, short, calm. No prices, ever. "Infraternal agent" always means the host
 * daemon. A value never repeats its key, and the heading says the version once.
 */
import type { VersionPillState } from "../../../../../packages/ui/src/version-pill.on-demand";
import type { KeyValueRow } from "../../../../../packages/ui/src/kv-list";
import type { Fleet } from "./updates";
import type { Target, VersionFacts } from "./source";

/** "1 host" or "2 hosts": the count with the matching word. */
export const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The panel's heading: the product and its version, said once. */
export const panelTitle = (facts: Pick<VersionFacts, "version">): string => `infraternal ${facts.version}`;

// ---- the Updates row ---------------------------------------------------------------------------------------------------

/** "1 update available", "3 updates available". */
export const updatesAvailable = (count: number): string => `${plural(count, "update", "updates")} available`;

/** Which things the targets are, for the tip: "this server, build-01 and nas". */
export function targetNames(targets: Target[]): string {
  const names = targets.map((t) => (t.server ? "this server" : t.name));
  return names.length <= 1 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** How the Updates row reads in one state: its value, its mark (or none) and its tooltip. */
export interface UpdatesLine { value: string; mark: NonNullable<KeyValueRow["mark"]> | undefined; tip: string }

/** What the Updates row's value says for a state, and its warm tooltip (which names the action a press will do). */
export function updatesLine(fleet: Fleet): UpdatesLine {
  switch (fleet.kind) {
    case "unknown": return { value: "Check for updates", mark: undefined, tip: "Check this server and every host for updates" };
    case "current": return { value: "Up to date", mark: "ok", tip: "Up to date. Press to check again" };
    case "available": return { value: `${updatesAvailable(fleet.targets.length)} — proceed?`, mark: "warn", tip: `Update ${targetNames(fleet.targets)} now` };
    case "failed": return { value: "Couldn't check — try again", mark: "off", tip: `${fleet.reason} Press to try again` };
    case "checking": return { value: "Checking for updates…", mark: "busy", tip: "Checking this server and every host" };
    case "updating": return { value: `Updating ${fleet.targets.length}…`, mark: "busy", tip: `Updating ${targetNames(fleet.targets)}` };
  }
}

/** The pill's state: the settled answer (a check in progress does not change it), the tooltip and the spoken name. */
export function pillState(facts: VersionFacts, settled: Fleet): VersionPillState {
  const version = `Version ${facts.version}`;
  const status = settled.kind === "current" ? "current" : settled.kind === "available" ? "available" : settled.kind === "failed" ? "offline" : "unknown";
  const line = status === "current" ? "Up to date"
    : status === "available" && settled.kind === "available" ? updatesAvailable(settled.targets.length)
      : status === "offline" ? "Couldn't check for updates" : undefined;
  return {
    version: facts.version,
    status,
    tip: line ?? version,
    label: `${version}. ${line ? `${line}. ` : ""}Opens version and updates`,
  };
}
