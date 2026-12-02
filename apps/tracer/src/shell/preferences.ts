// SPDX-License-Identifier: AGPL-3.0-only
/** Local Developer controls for the product shell rollout. */
import { readLocal, writeLocal } from "../../../../packages/ui/src/local-pref";

/** The app chooses one signed-in frame per load. */
const KEY = "tracer.app-shell";

/** True only after someone has opted in on this browser. */
export const appShellEnabled = (): boolean => readLocal(KEY) === "on";

/** Applies the explicit choice for this device, then rebuilds the signed-in surface. */
export function setAppShellEnabled(enabled: boolean): string | undefined {
  if (appShellEnabled() === enabled) return undefined;
  writeLocal(KEY, enabled ? "on" : "off");
  if (appShellEnabled() !== enabled) return "Couldn't save this setting on this device.";
  location.reload();
  return undefined;
}
