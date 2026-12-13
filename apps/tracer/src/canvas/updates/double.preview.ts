// SPDX-License-Identifier: AGPL-3.0-only

/**
 * PREVIEW BUILDS ONLY: an updates source that plays one fixed scene, so the Updates window can be looked at and
 * screenshotted before the product registers its live source (#935, #211).
 *
 * The product has no live updates source yet, so the window is hidden there. A preview build opened with
 * `?updates=<scene>` registers this one instead:
 * - `held`: a ready update that typing has held back for 12 minutes (D251 as amended 2026-12-12, "Cap + notice").
 * - `forced`: the update installed after typing held it back for the whole 30 minutes, and the window says why.
 * - `ready`: a ready update nobody holds back.
 *
 * Every call succeeds and changes nothing except the three settings, which are kept in memory. Production builds never
 * contain this module: `build.ts` resolves its import to an empty module unless the build is a preview build.
 */
import type { UpdateFacts, UpdatesSource } from "./source";

/** A marker string only this module contains; `mock-path-gate.ts` fails a production build that carries it. */
export const UPDATES_DOUBLE_MARKER = "infraternal-updates-double-v1";

/** One minute in milliseconds. */
const MINUTE = 60_000;

/** The facts of `scene` at `now`, or undefined for a scene this double does not play. */
function sceneFacts(scene: string, now: number): UpdateFacts | undefined {
  const base = {
    running: "0.5.2",
    channel: "stable" as const,
    automatic: true,
    quietMinutes: 5,
    checkedAt: now - 3 * MINUTE,
    rollback: { available: false } as const,
  };
  switch (scene) {
    case "held":
      return { ...base, state: { kind: "ready", version: "0.6.0", heldSince: now - 12 * MINUTE },
        history: [{ version: "0.5.2", from: "0.5.1", outcome: "applied", at: now - 3 * 24 * 60 * MINUTE }] };
    case "forced":
      return { ...base, running: "0.6.0", state: { kind: "current", installedWhileTyping: "0.6.0" },
        history: [
          { version: "0.6.0", from: "0.5.2", outcome: "applied", at: now - 4 * MINUTE },
          { version: "0.5.2", from: "0.5.1", outcome: "applied", at: now - 3 * 24 * 60 * MINUTE },
        ],
        rollback: { available: true, to: "0.5.2", copyId: "preview", lost: "Everything saved since 0.6.0 was installed 4 minutes ago is lost.", since: now - 4 * MINUTE } };
    case "ready":
      return { ...base, state: { kind: "ready", version: "0.6.0" }, history: [] };
    default:
      return undefined;
  }
}

/**
 * The preview source for `scene` (the `updates` query parameter), or undefined when there is no such scene. Its facts are
 * fixed at creation, so a screenshot reads the same every time; the settings rows change only the in-memory copy.
 */
export function previewUpdatesSource(scene: string | null): UpdatesSource | undefined {
  const facts = scene === null ? undefined : sceneFacts(scene, Date.now());
  if (!facts) return undefined;
  let current: UpdateFacts = facts;
  const listeners = new Set<() => void>();
  /** Replaces the facts with `next` and tells every open window. */
  const change = (next: UpdateFacts): Promise<void> => {
    current = next;
    for (const run of listeners) run();
    return Promise.resolve();
  };
  const source: UpdatesSource = {
    facts: () => current,
    check: () => Promise.resolve(),
    apply: () => Promise.resolve(),
    rollback: () => Promise.resolve(),
    setChannel: (channel) => change({ ...current, channel }),
    setAutomatic: (automatic) => change({ ...current, automatic }),
    setQuietMinutes: (quietMinutes) => change({ ...current, quietMinutes }),
    onChange: (run) => { listeners.add(run); return () => listeners.delete(run); },
  };
  // The marker rides on the source so a bundle that carries this module carries it too, for the gate to find.
  return Object.assign(source, { marker: UPDATES_DOUBLE_MARKER });
}
