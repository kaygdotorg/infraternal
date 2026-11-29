// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every sentence the People window and the invite card say (#643 mockup), in one place so the owner can read and change
 * the wording without reading layout code. Plain words about what happens to the person (TASTE), never "grant" or
 * "policy" (D252), and no prices (D32).
 */
import { PLACES, type GivenRole, type Person, type Role } from "./double";

/** The name of a role as the app writes it. */
export const ROLE_NAME: Record<Role, string> = { owner: "Owner", admin: "Admin", member: "Member" };

/** What a role can do, in one sentence, shown under the choice. */
export const ROLE_EFFECT: Record<GivenRole, string> = {
  member: "Uses their own terminals and machines. They can't see other people's sessions or change this server.",
  admin: "Also invites and removes people, and manages machines, the mesh and updates.",
};

/**
 * The consequence of D216 that the person inviting should know before they make the link: the mesh is open between
 * machines until rules are added, while signing in stays a separate check (D235).
 */
export const MESH_EFFECT = "A machine they add can reach your other machines on the mesh until you add rules. Signing in to one still needs login access.";

/** The row that says how full the server is. */
export const placesLine = (taken: number): string => `${taken} of ${PLACES}`;

/** Said instead of the invite button when there is no room (TASTE: no control that looks dead without a reason). */
export const FULL_LINE = `All ${PLACES} places are taken. Remove someone or cancel an invite to free one.`;

/** "1 machine", "3 machines". */
export const machinesLine = (count: number): string => (count === 0 ? "None" : count === 1 ? "1 machine" : `${count} machines`);

/** What removing someone does, said under the Remove row before anything happens. */
export function removalEffect(person: Pick<Person, "machines">): string {
  const base = "Signs them out and closes their terminals.";
  if (person.machines === 0) return base;
  return `${base} Their ${person.machines === 1 ? "machine leaves" : `${person.machines} machines leave`} the mesh.`;
}

/** The quiet line under an open invite's name. */
export const inviteLine = (role: GivenRole, expiresIn: string): string => `${ROLE_NAME[role]} · ${expiresIn} left`;
