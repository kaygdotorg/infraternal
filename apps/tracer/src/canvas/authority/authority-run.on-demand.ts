// SPDX-License-Identifier: AGPL-3.0-only
/**
 * On demand: the one passkey-ceremony call and its failure wording, shared by the sign-in step, the palette row
 * and Settings → Devices (see authority-unlock.ts, which keeps the lock's state and loads this on first use).
 */
/** Shown when the ceremony fails without a more specific reason; the same words in the sign-in step, the palette and Settings. */
export const UNLOCK_FAILED = "Passkey confirmation did not finish. Try again.";
import type { CoreScreen } from "../../core-screen";
import { ServiceError, type AuthorityService, type AuthorityStatus } from "./authority-service";

/** Tell a new admin what must happen before their passkey can seal a copy. */
export const CA_GRANT_WAIT = "Another admin must unlock device connections before you can set up your passkey.";

/** The toast after a successful passkey ceremony; the same words in every surface. */
export const UNLOCKED = "Device connections unlocked";
/** The action id the palette row and legacy canvas use to run the unlock ceremony. */
export const ACTION_UNLOCK = "canvas:unlockauthority";
const STALE_MS = 30_000;

/** The heading and palette label for the ceremony: setup before a CA exists, unlock after a restart. */
export function deviceConnectionsTitle(initialized: boolean): string {
  return initialized ? "Unlock device connections" : "Set up device connections";
}

export type UnlockResult = { ok: true } | { ok: false; message: string };

/** Runs the passkey ceremony once. Never throws: the caller shows `message` where it shows errors. */
export async function runUnlock(service: AuthorityService): Promise<UnlockResult> {
  if (!service.unlockAuthority) return { ok: false, message: UNLOCK_FAILED };
  try { await service.unlockAuthority(); return { ok: true }; }
  catch (error: unknown) { return { ok: false, message: error instanceof ServiceError ? error.message : UNLOCK_FAILED }; }
}

/** Full public status for administrators; unavailable or refused status clears any previously displayed warning. */
export async function readStatus(service: AuthorityService): Promise<AuthorityStatus | undefined> {
  try {
    return await service.authorityStatus?.();
  } catch { return undefined; }
}

/** Tells the person how the ceremony ended, in the words every surface shares. */
export function announce(toast: CoreScreen["toast"], result: UnlockResult): void {
  if (result.ok) toast.show({ message: UNLOCKED });
  else toast.show({ message: result.message, tone: "error", duration: 5000 });
}
