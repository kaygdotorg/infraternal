// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Which device is the computer the server runs on, as the person said it (D512, server-own-device.md §7.4 option (a)).
 *
 * The server learns nothing: the person picks the device once, in the Console list, and this browser keeps the pick for
 * the signed-in account. It grants nothing either. The server's name, the built-in row and their splits then open
 * terminals on that device's installation ID, through the same pinned key as any other open. A device's name is never
 * used to find it: another device may carry the same name (Astra G3 P1).
 *
 * Kept in localStorage under the account's key (`ownDeviceKey`), not IndexedDB: the read is synchronous, so the first
 * paint already shows the chosen device instead of the built-in row flashing first, and the account sweep removes it
 * on sign-out (D245) like every other account-scoped key.
 */
import { ownDeviceKey } from "../../account-storage";
import { isCanonicalUuid } from "../../identifiers";

/** Reads and changes the chosen device. */
export interface OwnDeviceChoice {
  /** The chosen device's installation ID, or `undefined` when none was chosen (or storage can't be read). */
  get(): string | undefined;
  /** Choose `id`, or clear the choice with `undefined`. A storage that refuses the write keeps the choice for this page. */
  set(id: string | undefined): void;
}

/** The choice for `account`, in `storage` (the page's localStorage unless a test gives one). */
export function ownDeviceChoice(account: string, storage: () => Pick<Storage, "getItem" | "setItem" | "removeItem"> = () => localStorage): OwnDeviceChoice {
  const key = ownDeviceKey(account);
  let current: string | undefined;
  try {
    const stored = storage().getItem(key);
    current = stored && isCanonicalUuid(stored) ? stored : undefined;
  } catch { current = undefined; }
  return {
    get: () => current,
    set(id) {
      current = id && isCanonicalUuid(id) ? id : undefined;
      try {
        if (current) storage().setItem(key, current);
        else storage().removeItem(key);
      } catch { /* The page keeps the choice; a refused write only means the next page asks again. */ }
    },
  };
}
