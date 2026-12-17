// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The seam between the device-connections (CA) unlock surfaces and the server (D183, #87).
 *
 * The unlock control, the unlock run and the sign-in step ask an `AuthorityService` for the CA's public status and for
 * the unlock ceremony, and get plain data back. `createAuthorityService` is the real one: it loads
 * `authority.on-demand.ts` on first use, so none of the ceremony code weighs on the page until a person needs it. A
 * failure is a `ServiceError` whose text is shown as is; the surfaces never fake success.
 */
import { onDemand } from "../../on-demand";

/** Public root metadata returned with CA lock state; the root certificate body stays unused by status surfaces. */
export interface AuthorityRootStatus {
  generation: number;
  fingerprint: string;
  not_after: number;
  remaining_seconds: number | null;
  warning_level: "none" | "365d" | "90d" | "30d" | "7d" | "expired" | "unknown";
}

/** Public-only CA status for administrators. Older servers may return only initialization and lock state. */
export interface AuthorityStatus {
  available?: boolean;
  initialized: boolean;
  locked: boolean | null;
  clock_healthy?: boolean;
  /** The signed-in administrator must seal a copy before they can unlock a cold server. */
  pending_copy?: boolean;
  roots?: AuthorityRootStatus[];
}

/** A failure shown as is. `unavailable` means the server does not offer the feature yet. */
export class ServiceError extends Error {
  /** Keeps the message as shown and the failure's kind. */
  constructor(message: string, readonly kind: "unavailable" | "refused" | "network" = "refused") { super(message); }
}

/** What the unlock surfaces need from the server: the CA's public lock and expiry status, and the unlock ceremony. */
export interface AuthorityService {
  /** Checks CA lock and public expiry status; the server restricts root metadata to administrators. */
  authorityStatus?(): Promise<AuthorityStatus>;
  /** Sets up or unlocks device connections with the administrator's passkey. Rejects with a `ServiceError`. */
  unlockAuthority?(): Promise<void>;
}

/** The real service: both calls load the ceremony module on first use. */
export function createAuthorityService(): AuthorityService {
  return {
    authorityStatus: () => onDemand(() => import("./authority.on-demand")).then((module) => module.authorityStatus()),
    unlockAuthority: () => onDemand(() => import("./authority.on-demand")).then((module) => module.unlockAuthority()),
  };
}
