// SPDX-License-Identifier: AGPL-3.0-only
/** Starts the phone card with the signed-in screen while desktop fetches the regular toolbar. */
import type { createPhoneContextBar } from "./phone-context-bar";

/** Keeps landscape phones eligible while retaining the desktop header on narrow mouse-driven windows. */
export const PHONE_CONTEXT_QUERY = "(pointer: coarse) and (max-width: 720px), (pointer: coarse) and (max-device-width: 480px), (pointer: coarse) and (max-device-height: 480px)";

/** The phone's toolbar is first-screen code. Start its download alongside Canvas and keep the normal toolbar if it cannot load. */
export function loadPhoneContext(): Promise<typeof createPhoneContextBar | undefined> | undefined {
  if (!matchMedia(PHONE_CONTEXT_QUERY).matches) return undefined;
  return import("./phone-context-bar").then((module) => module.createPhoneContextBar, () => undefined);
}
