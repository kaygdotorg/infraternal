// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The words people read for an API-key scope. A scope id such as `device:approve` is for the server and the command
 * line; wherever the browser shows a scope (the sign-in approval page, the API-key list) it shows `scopeLabel(scope)`.
 *
 * A scope with a label shows the label; any other scope still shows its id until it gets one. Each label is the sign-in
 * crate's own (`DEVICE_APPROVE_LABEL` in `crates/infraternal-sign-in/src/lib.rs`), and `approval-scopes.test.ts` fails
 * when the two differ. This module has no imports, so any view can use it without pulling in more code.
 */

/** Labels by scope id. Only scopes whose id says too little have one. */
export const SCOPE_LABELS: ReadonlyMap<string, string> = new Map([
  ["device:approve", "Approve new browsers and devices"],
]);

/** What a person reads for `scope`: its label, or its id when it has none. */
export function scopeLabel(scope: string): string {
  return SCOPE_LABELS.get(scope) ?? scope;
}
