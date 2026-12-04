// SPDX-License-Identifier: AGPL-3.0-only
/** The test double's waiting devices (#580): an ordinary phone and one with an unbreakable long name. */
import type { DevicesWaitingService } from "../devices-waiting.on-demand";

/** Two waiting devices, newest first. */
export function mockDevicesWaiting(): DevicesWaitingService {
  return {
    list: () => Promise.resolve([
      { request: "a".repeat(43), name: "iPhone", expires_in: 600, match_words: ["unit", "shock", "unhappy"] },
      { request: "b".repeat(43), name: `ipad-${"studio".repeat(12)}`, expires_in: 600, match_words: ["umbrella", "mountain", "discover"] },
    ]),
  };
}
