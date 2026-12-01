// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every sentence the People window and the invite card say (#643), in one place so the owner can read and change
 * the wording without reading layout code. Plain words about what happens to the person (TASTE), never "grant" or
 * "policy" (D252), and no prices (D32).
 */
import { PLACES, type GivenRole, type Role } from "./model";

/** The name of a role as the app writes it. */
export const ROLE_NAME: Record<Role, string> = { owner: "Owner", admin: "Admin", member: "Member" };

/** What a role can do, in one sentence, shown under the choice. */
export const ROLE_EFFECT: Record<GivenRole, string> = {
  member: "Uses their own terminals and machines. They can't see other people's sessions or change this server.",
  admin: "Also invites and removes people, and manages machines, the mesh and updates.",
};

/** Shown until this Admin sets up server unlock with their own passkey. */
export const CA_PENDING_EFFECT = "They can’t unlock the server yet. Another Admin may need to unlock it before they can set up their passkey.";

/**
 * The consequence of D216 that the person inviting should know before they make the link: the mesh is open between
 * machines until rules are added, while signing in stays a separate check (D235).
 */
export const MESH_EFFECT = "A machine they add can reach your other machines on the mesh until you add rules. Signing in to one still needs login access.";

/** The row that says how full the server is. */
export const placesLine = (taken: number): string => `${taken} of ${PLACES}`;

/** Said instead of the invite button when there is no room (TASTE: no control that looks dead without a reason). */
export const FULL_LINE = `All ${PLACES} places are taken. Remove someone or cancel an invite to free one.`;

/** The quiet line under an open invite's name. */
export const inviteLine = (role: GivenRole, expiresIn: string): string => `${ROLE_NAME[role]} · ${expiresIn} left`;
