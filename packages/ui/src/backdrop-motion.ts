// SPDX-License-Identifier: AGPL-3.0-only
/**
 * When a background may move (#691, J1636; D432). A shader background moves all the time by default. It is still when any of these holds:
 *
 * - The person asked for reduced motion (`prefers-reduced-motion: reduce`).
 * - The page is hidden (`document.hidden`).
 * - The person turned on "Animate only on power" and the device is not charging. The Battery Status API (`navigator.getBattery()`)
 *   answers that; a browser without it (Firefox, Safari: https://developer.mozilla.org/docs/Web/API/Battery_Status_API) cannot tell,
 *   so with the switch on it stays still there. With the switch off the API is never asked.
 *
 * Nothing here polls. It wakes on `chargingchange` (only while the switch is on), the reduced-motion media query and
 * `visibilitychange`. While the answer is "no" the background owner keeps no timer, no animation frame and no WebGL context.
 */

/** The part of the Battery Status API this module reads. */
export interface BatteryLike {
  charging: boolean;
  addEventListener(type: "chargingchange", listener: () => void): void;
  removeEventListener(type: "chargingchange", listener: () => void): void;
}

/** What the module reads from the page; tests and checks pass their own. */
export interface MotionEnvironment {
  /** Resolves the battery, or `undefined` when the browser has no Battery Status API. */
  battery(): Promise<BatteryLike | undefined>;
  /** The reduced-motion media query. */
  reduced: Pick<MediaQueryList, "matches" | "addEventListener" | "removeEventListener">;
  /** The document whose visibility counts. */
  doc: Pick<Document, "hidden" | "addEventListener" | "removeEventListener">;
}

/** Why the background is still, for the notice under the picker. */
export type StillReason = "reduced-motion" | "hidden" | "no-battery-api" | "on-battery" | "unknown";

/** The motion state of the page: a yes or no, the reason when it is no, and a way to hear about changes. */
export interface BackdropMotion {
  /** True when a background may move right now. */
  moving(): boolean;
  /** Why not, when {@link moving} is false. `unknown` lasts only until the battery answers the first time. */
  reason(): StillReason | undefined;
  /** True when the person limits movement to a device that is charging. */
  onlyOnPower(): boolean;
  /** Turns "Animate only on power" on or off; asks the battery the first time it is on. */
  setOnlyOnPower(on: boolean): void;
  /** Calls `listener` whenever the answer may have changed; returns its remover. */
  onChange(listener: () => void): () => void;
  /** Removes every listener the module added. */
  dispose(): void;
}

/** The page's real environment. `getBattery` is Chromium-only, so it is looked up, never assumed. */
export function pageEnvironment(): MotionEnvironment {
  const nav = navigator as Navigator & { getBattery?: () => Promise<BatteryLike> };
  return {
    battery: () => (typeof nav.getBattery === "function" ? nav.getBattery().catch(() => undefined) : Promise.resolve(undefined)),
    reduced: matchMedia("(prefers-reduced-motion: reduce)"),
    doc: document,
  };
}

/** Starts watching `env`. One instance serves the whole page. */
export function createBackdropMotion(env: MotionEnvironment = pageEnvironment(), options: { onlyOnPower?: boolean; save?(on: boolean): void } = {}): BackdropMotion {
  let powerOnly = options.onlyOnPower ?? false;
  const listeners = new Set<() => void>();
  let battery: BatteryLike | undefined;
  let asked = false;
  let disposed = false;
  const notify = (): void => { for (const listener of [...listeners]) listener(); };
  const reason = (): StillReason | undefined => {
    if (env.reduced.matches) return "reduced-motion";
    if (env.doc.hidden) return "hidden";
    if (!powerOnly) return undefined;
    if (!asked) return "unknown";
    if (!battery) return "no-battery-api";
    return battery.charging ? undefined : "on-battery";
  };
  env.reduced.addEventListener("change", notify);
  env.doc.addEventListener("visibilitychange", notify);
  let asking = false;
  /** Asks the battery once, the first time the answer matters. */
  const askBattery = (): void => {
    if (asking || disposed) return;
    asking = true;
    void env.battery().then((found) => {
      if (disposed) return;
      asked = true;
      battery = found;
      if (powerOnly) battery?.addEventListener("chargingchange", notify);
      notify();
    });
  };
  if (powerOnly) askBattery();
  return {
    moving: () => reason() === undefined,
    reason,
    onlyOnPower: () => powerOnly,
    setOnlyOnPower(on) {
      if (on === powerOnly) return;
      powerOnly = on;
      options.save?.(on);
      if (on) {
        if (asked) battery?.addEventListener("chargingchange", notify);
        else askBattery();
      } else {
        battery?.removeEventListener("chargingchange", notify);
      }
      notify();
    },
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    dispose() {
      disposed = true;
      listeners.clear();
      env.reduced.removeEventListener("change", notify);
      env.doc.removeEventListener("visibilitychange", notify);
      battery?.removeEventListener("chargingchange", notify);
    },
  };
}
