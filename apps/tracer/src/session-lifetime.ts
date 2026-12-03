// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How this page's own passkey confirmation reaches the open canvas (#706, R250-02).
 *
 * Every passkey sign-in creates a new browser session, and so a new account lifetime. The canvas ends its screen when a
 * reconnect brings a lifetime other than its own, because that is what another account's sign-in looks like. A confirmation
 * this page asked for, of the same account, is not that: `auth.ts` announces the lifetime it is about to switch on, and the
 * canvas decides whether it belongs to its account. Nothing else may announce one. The value is a public label: it grants
 * nothing and is never stored. A sign-in that fails after the announcement takes the label back, so the canvas does not
 * keep waiting for a session that was rolled back.
 */

/** The account a passkey just signed in, and the lifetime of the session that sign-in created. */
export interface SignedInAgain {
  userId: string;
  incarnation: string;
}

/** Who is told about the next sign-in made from this page. */
const listeners = new Set<(next: SignedInAgain) => void>();
/** Who is told that an announced sign-in failed and was rolled back. */
const retractions = new Set<(next: SignedInAgain) => void>();

/** Calls `run` for every sign-in this page makes from now on, and `retracted` when one it was told about is rolled back. Returns the remover. */
export function onSignedInAgain(run: (next: SignedInAgain) => void, retracted?: (next: SignedInAgain) => void): () => void {
  listeners.add(run);
  if (retracted) retractions.add(retracted);
  return () => { listeners.delete(run); if (retracted) retractions.delete(retracted); };
}

/** Tells the listeners that this page's own passkey sign-in is switching `next` on. For `auth.ts` only. */
export function announceSignedInAgain(next: SignedInAgain): void {
  for (const run of listeners) run(next);
}

/** Tells the listeners that the sign-in announced as `next` failed and its session was rolled back. For `auth.ts` only. */
export function retractSignedInAgain(next: SignedInAgain): void {
  for (const run of retractions) run(next);
}
