// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The product's passkey ask, handed to the Browser Extension rows (#580, J1879).
 *
 * `canvas/product.ts` owns the one passkey sheet (sign in again, then reconnect so the socket carries the fresh
 * sign-in). Settings builds the rows later and elsewhere, so the product registers that ask here once and the rows read it
 * when a press needs the browser admin window. Nothing is stored but one function.
 */

/** The registered ask; absent before the product has registered it. */
let ask: (() => Promise<void>) | undefined;

/** The product registers its passkey ask. Returns the remover. */
export function registerExtensionConfirm(run: () => Promise<void>): () => void {
  ask = run;
  return () => { if (ask === run) ask = undefined; };
}

/** Asks for the passkey tap in place. Rejects when nothing is registered, so a press shows its refusal instead of hanging. */
export function confirmForExtension(): Promise<void> {
  return ask ? ask() : Promise.reject(new Error("no passkey ask"));
}
