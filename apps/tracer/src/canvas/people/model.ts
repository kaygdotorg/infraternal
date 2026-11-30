// SPDX-License-Identifier: AGPL-3.0-only
/** The live roster and the passkey actions used by the People window. */
import { changePeople, readPeople, type PeopleLink, type PeopleRoster } from "../../auth";
import { deviceName } from "../../onboarding";

/** Community places include both accounts and unspent invites. */
export const PLACES = 6;

/** A role that an admin can assign. */
export type GivenRole = "admin" | "member";

/** Ownership is immutable and cannot be assigned or invited. */
export type Role = GivenRole | "owner";

/** The account fields the roster renders. */
export interface Person {
  id: string;
  username: string;
  name: string;
  role: Role;
  you: boolean;
  caPending?: boolean;
}

/** The status and stable identity of an open link. */
export interface Invite {
  id: string;
  username: string;
  role: GivenRole;
  expiresIn: string;
}

/** A loaded roster with its live actions. */
export interface PeopleModel {
  people(): readonly Person[];
  invites(): readonly Invite[];
  taken(): number;
  invite(username: string, role: GivenRole): Promise<PeopleLink>;
  renew(invite: Invite): Promise<PeopleLink>;
  cancel(invite: Invite): Promise<void>;
  setRole(person: Person, role: GivenRole): Promise<void>;
  remove?(person: Person): Promise<void>;
  onChange(listener: () => void): () => void;
}

/** Show whole hours or minutes, with the same short form on narrow windows. */
function timeLeft(expires: number): string {
  const minutes = Math.ceil((expires * 1000 - Date.now()) / 60_000);
  if (minutes <= 1) return "less than a minute";
  if (minutes < 60) return `${minutes} minutes`;
  const hours = Math.ceil(minutes / 60);
  return hours === 1 ? "1 hour" : `${hours} hours`;
}

/** Load the roster at window open and refresh it after every accepted change. */
export async function loadPeople(): Promise<PeopleModel> {
  let roster = await readPeople();
  const user = roster.caller;
  const listeners = new Set<() => void>();
  let changing = false;

  /** Keep only one passkey prompt active for this window. */
  async function change<T>(action: Parameters<typeof changePeople>[2]): Promise<T> {
    if (changing) throw new Error("Finish the open passkey prompt first.");
    changing = true;
    try {
      const result = await changePeople<T>(user, deviceName(), action);
      // A response can carry the only copy of a link. Return it even if a
      // refresh fails after the change was committed.
      const updated = await readPeople().catch(() => undefined);
      if (updated) roster = updated;
      for (const listener of listeners) listener();
      return result;
    } finally { changing = false; }
  }

  /** Derive the row at render time so a stale list cannot show an expired reservation. */
  const open = (): PeopleRoster["invites"] => roster.invites.filter((invite) => invite.expires * 1000 > Date.now());
  return {
    people: () => roster.people.map((person) => ({
      id: person.id, username: person.username, name: person.display_name || person.username,
      role: person.owner ? "owner" : person.admin ? "admin" : "member", you: person.id === user, caPending: person.ca_pending === true,
    })),
    invites: () => open().map((invite) => ({
      id: invite.id, username: invite.username, role: invite.admin ? "admin" : "member", expiresIn: timeLeft(invite.expires),
    })),
    taken: () => roster.people.length + open().length,
    invite: (username, role) => change({ kind: "people.invite", username, role }),
    renew: ({ id }) => change({ kind: "people.invite.rotate", id }),
    cancel: ({ id }) => change({ kind: "people.invite.cancel", id }),
    async setRole({ id }, role) {
      await change({ kind: "people.role", id, role });
      if (id === user && role === "member") location.reload();
    },
    ...(roster.can_remove ? { remove: ({ id }: Person) => change<void>({ kind: "people.remove", id }) } : {}),
    onChange(listener) { listeners.add(listener); return () => listeners.delete(listener); },
  };
}
