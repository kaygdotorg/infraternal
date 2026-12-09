// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The rules of the "Store on" choice at New vault (#830 S3), apart from any screen so they can be tested on their own:
 * - only hosts that store vaults are offered (the caller filters);
 * - exactly one such host is chosen already, because there is nothing to decide;
 * - with two or more, nothing is chosen until the owner picks one, and the app never picks between them. The server's word
 *   about which host stores vaults must not decide where a new vault goes (the Neon review of jsec-source, P1-2);
 * - Create needs a name and a chosen host that is still offered.
 *
 * The caller keeps only the owner's own pick and asks for the choice again whenever the offered hosts change. A host that
 * was chosen because it was alone is never remembered as a pick, so when a second host turns on the choice empties instead
 * of quietly staying on the first one.
 *
 * Today only the preview's New vault mockup uses these (D452: the owner sees the mockup before it is built).
 */

/** A host that can be chosen: its id is enough for the rules. */
export interface StoreOnHost { readonly id: string }

/**
 * The chosen host's id, or "" for none. `picked` is the host the owner chose by hand, if any: it stays chosen while it is
 * offered. Without one, a lone host is chosen, and with none or several nothing is.
 */
export function storeOnChoice(hosts: readonly StoreOnHost[], picked = ""): string {
  if (picked && hosts.some((host) => host.id === picked)) return picked;
  return hosts.length === 1 ? hosts[0]!.id : "";
}

/** Whether Create can run: a name that is not only spaces, and a chosen host that is still offered. */
export function canCreateVault(name: string, chosen: string, hosts: readonly StoreOnHost[]): boolean {
  return name.trim() !== "" && chosen !== "" && hosts.some((host) => host.id === chosen);
}
