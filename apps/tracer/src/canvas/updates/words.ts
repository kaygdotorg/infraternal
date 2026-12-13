// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The plain words of the Updates controls (#211, S5), as pure functions so every state can be tested without a screen.
 *
 * No toast ever carries an update (owner, 2026-11-22): the Inbox item and the sidebar mark are the only voices outside this window.
 *
 * TASTE: a message says what happens to the person, in one sentence, with no ids or enum names; a button is a verb; the
 * version is written once. Times read as "2 hours ago".
 */
import { ROLLBACK_HOURS, TYPING_CAP_MINUTES, type UpdateFacts, type UpdateHistoryEntry, type UpdateState } from "./source";

/** "just now", "5 minutes ago", "2 hours ago", "3 days ago". */
export function ago(at: number, now: number): string {
  const minutes = Math.max(0, Math.round((now - at) / 60_000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} ${minutes === 1 ? "minute" : "minutes"} ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} ${hours === 1 ? "hour" : "hours"} ago`;
  const days = Math.round(hours / 24);
  return `${days} ${days === 1 ? "day" : "days"} ago`;
}

/** The status row: its value, the mark before it (`ok` a tick, `warn` a waiting item, `off` something that did not work, `busy` work now), and an optional meter. */
export interface StatusLine { value: string; mark?: "ok" | "off" | "warn" | "busy"; meter?: number; detail?: string }

/**
 * What the Status row says for a state. `quietMinutes` and `automatic` (whether a staged version installs by itself) are only used by
 * the waiting state; `now` (milliseconds since the epoch) only to say how long typing may still hold an update back (#935).
 */
export function statusLine(state: UpdateState, quietMinutes: number, automatic = true, now = Date.now()): StatusLine {
  switch (state.kind) {
    // This server cannot update at all; the Automatic updates switch is a different thing and keeps its own name.
    case "off": return { value: "Updates are not available", mark: "off", detail: state.reason };
    case "never": return { value: "Not checked yet" };
    case "current": return state.installedWhileTyping
      ? { value: "Up to date", mark: "ok", detail: `${state.installedWhileTyping} installed while someone was typing, after waiting ${TYPING_CAP_MINUTES} min for a pause.` }
      : { value: "Up to date", mark: "ok" };
    case "checking": return { value: "Checking for updates…", mark: "busy" };
    case "downloading": return { value: `Downloading ${state.version}`, mark: "busy", meter: state.percent, detail: `${Math.round(state.percent)}%` };
    case "ready": if (automatic && state.heldSince !== undefined) return heldLine(state.version, state.heldSince, quietMinutes, now);
      return { value: `${state.version} is ready`, mark: "warn",
      detail: automatic ? `It installs when nobody has typed for ${quietMinutes} min, or now if you choose.` : "It installs when you choose Update now." };
    case "applying": return { value: state.phase === "switching" ? `Installing ${state.version}…` : `Checking ${state.version}…`, mark: "busy",
      detail: state.phase === "switching" ? "Your sessions stay open." : "If it does not start well within 2 minutes, the previous version comes back." };
    case "rolled-back": return { value: `${state.version} was undone`, mark: "warn", detail: state.reason };
    case "failed": return { value: "The update did not finish", mark: "off", detail: `${state.reason} Nothing was changed.` };
    case "offline": return { value: "Couldn't reach the release server", mark: "off", detail: state.reason };
  }
}

/**
 * The Status row while typing holds a ready update back (#935): it waits for a pause of `quietMinutes`, but installs anyway
 * `TYPING_CAP_MINUTES` after the hold began. The minutes left round up, so the line never says 0 before it installs.
 */
function heldLine(version: string, heldSince: number, quietMinutes: number, now: number): StatusLine {
  const left = Math.max(1, Math.ceil((heldSince + TYPING_CAP_MINUTES * 60_000 - now) / 60_000));
  return { value: "Update waiting until you stop typing", mark: "warn",
    detail: `${version} installs once nobody has typed for ${quietMinutes} min, or in ${left} min at the latest.` };
}

/** One line of history: "0.5.0 · installed · 2 hours ago", plus why for an undone or failed one. */
export function historyLine(entry: UpdateHistoryEntry, now: number): { title: string; sub: string } {
  const what = entry.outcome === "applied" ? "installed" : entry.outcome === "rolled-back" ? "undone" : "did not finish";
  const when = ago(entry.at, now);
  const base = entry.from ? `from ${entry.from}, ${when}` : when;
  return { title: `${entry.version} ${what}`, sub: entry.reason ? `${base}\n${entry.reason}` : base };
}

/** What a roll back costs, in the sentence the confirmation shows (D295): everything saved since the copy of the database was taken. */
export function lostSince(version: string, since: number, now: number): string {
  return `Everything saved since ${version} was installed ${ago(since, now)} is lost: new keys, shares, devices and settings changes. Terminal sessions stay open.`;
}

/** The confirmation before Roll back: what comes back, and what is lost (D295). */
export function rollbackConfirm(to: string, lost: string): { title: string; effect: string; confirmLabel: string; cancelLabel: string } {
  return { title: `Go back to ${to}?`, effect: lost, confirmLabel: "Roll back", cancelLabel: "Keep this version" };
}

/** The Inbox item's title (D155 U5: "Update <version> is ready"; the plan's dotted form predates the no-middle-dots rule). */
export const inboxTitle = (version: string): string => `Update ${version} is ready`;

/** The Inbox item's body: why it waits and what Update now does. */
export function inboxBody(version: string, quietMinutes: number, automatic = true): string {
  const when = automatic ? `It installs by itself once nobody has typed for ${quietMinutes} min.` : "Automatic updates are off, so it waits for Update now.";
  return `${version} is downloaded and checked. ${when} Installing restarts the server, keeps your sessions open and reloads this page when you are idle.`;
}

/** The question before the channel moves to Edge: names the risk (D185 labels edge as may break) and what stays safe. */
export function edgeConfirm(): { title: string; effect: string; confirmLabel: string; cancelLabel: string } {
  return {
    title: "Switch to Edge?",
    effect: "Edge gets every build first and may break. If a new build fails to start, the previous version comes back by itself.",
    confirmLabel: "Use Edge",
    cancelLabel: "Stay on Stable",
  };
}

/** Whether a roll back is still offered at `now`: only for `ROLLBACK_HOURS` after the update (owner, 2026-11-22). */
export function rollbackOffered(rollback: UpdateFacts["rollback"], now: number): boolean {
  return rollback.available && now - rollback.since < ROLLBACK_HOURS * 3_600_000;
}

/** Which buttons the window offers now: the verb for each, and whether it can be pressed. Roll back also needs the update to be under a day old. */
export function buttons(facts: Pick<UpdateFacts, "state" | "rollback">, now: number): { check: boolean; apply: boolean; rollback: boolean } {
  const { kind } = facts.state;
  const busy = kind === "checking" || kind === "downloading" || kind === "applying";
  return { check: !busy && kind !== "off", apply: kind === "ready", rollback: !busy && kind !== "off" && rollbackOffered(facts.rollback, now) };
}
