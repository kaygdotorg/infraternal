// SPDX-License-Identifier: AGPL-3.0-only
/** Local Developer controls for the product shell rollout. */
import { readLocal } from "../../../../packages/ui/src/local-pref";

/** The app chooses one signed-in frame per load. */
export const APP_SHELL_KEY = "tracer.app-shell";

/** True only after someone has opted in on this browser. */
export const appShellEnabled = (): boolean => readLocal(APP_SHELL_KEY) === "on";
