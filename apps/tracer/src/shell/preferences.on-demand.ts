// SPDX-License-Identifier: AGPL-3.0-only
/** Applies the device's explicit Developer rollout choice. */
import { writeLocal } from "../../../../packages/ui/src/local-pref";
import { APP_SHELL_KEY, appShellEnabled } from "./preferences";

/** Save the choice before rebuilding the signed-in surface. */
export function setAppShellEnabled(enabled: boolean): string | undefined {
  if (appShellEnabled() === enabled) return undefined;
  writeLocal(APP_SHELL_KEY, enabled ? "on" : "off");
  if (appShellEnabled() !== enabled) return "Couldn't save this setting on this device.";
  location.reload();
  return undefined;
}
