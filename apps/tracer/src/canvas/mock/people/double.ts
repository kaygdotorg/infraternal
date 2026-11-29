// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The fixture behind the basic-invites mockup (#643, D162): who is on this server, which invites are still open, and the
 * four things an admin can do (invite, make a new link, cancel, change a role or remove someone). It lives in the tab's
 * memory, saves nothing and talks to no server. Every name, link and recovery word here is invented.
 *
 * The rules it enforces are the grill's recommended answers on #643, so the owner can click through them. They are a
 * proposal, not decisions: six places (D32), counting people and open invites; two roles; links that work once for 24 hours.
 */

/** Community has room for six people (D32). Open invites hold a place, so an accepted link always fits. */
export const PLACES = 6;

/** The roles of basic invites. The owner is the first account: it cannot be given away, changed or removed here. */
export type Role = "owner" | "admin" | "member";

/** The roles an invite or a role change can hand out. */
export type GivenRole = Exclude<Role, "owner">;

/** One person who can sign in. */
export interface Person {
  username: string;
  /** The display name; the username when the person set none. */
  name: string;
  role: Role;
  /** True for the person looking at the screen. */
  you?: boolean;
  /** When they last used the server, in words. */
  seen: string;
  /** How many machines they added; removing the person takes these off the mesh (D237 Q17d). */
  machines: number;
}

/** An invite nobody has accepted yet. The link itself is not kept: it is shown once, when it is made. */
export interface Invite {
  username: string;
  role: GivenRole;
  /** How long the link still works, in words. */
  expiresIn: string;
}

/** The states the review can jump between from the palette. */
export type ScenarioId = "team" | "solo" | "full" | "long";

/** A named state, with the words its palette row shows. */
export interface Scenario {
  id: ScenarioId;
  label: string;
  hint: string;
  people: readonly Person[];
  invites: readonly Invite[];
}

/** The owner in every scenario. */
const OWNER: Person = { username: "kayg", name: "kayg", role: "owner", you: true, seen: "active now", machines: 4 };
/** The people of the ordinary team: an admin, then members; the full scenario adds the last two. */
const ASHA: Person = { username: "asha", name: "Asha Verma", role: "admin", seen: "2 hours ago", machines: 2 };
/** A member with one machine. */
const RAVI: Person = { username: "ravi", name: "Ravi Menon", role: "member", seen: "yesterday", machines: 1 };
/** A member who added nothing: removing them takes no machine off the mesh. */
const MEERA: Person = { username: "meera", name: "Meera Iyer", role: "member", seen: "3 days ago", machines: 0 };
/** The fifth person of the full server. */
const SAM: Person = { username: "sam", name: "Sam Okafor", role: "member", seen: "last week", machines: 3 };

/** The states of the review: an ordinary team, a server with one person, a full server, and the worst-case names (TASTE). */
export const SCENARIOS: readonly Scenario[] = [
  { id: "team", label: "4 of 6 places taken", hint: "an admin, a member and one open invite",
    people: [OWNER, ASHA, RAVI], invites: [{ username: "priya", role: "member", expiresIn: "23 hours" }] },
  { id: "solo", label: "just you", hint: "nobody invited yet", people: [OWNER], invites: [] },
  { id: "full", label: "all 6 places taken", hint: "five people and one open invite",
    people: [OWNER, ASHA, RAVI, MEERA, SAM], invites: [{ username: "priya", role: "member", expiresIn: "4 hours" }] },
  { id: "long", label: "long names", hint: "32-character usernames and a long display name",
    people: [
      OWNER,
      { username: "alexandria-montgomery-feathersto", name: "Alexandria Montgomery-Featherstonehaugh of Northwind", role: "admin", seen: "11 months ago", machines: 128 },
      { username: "x_x_x_x_x_x_x_x_x_x_x_x_x_x_x_x_", name: "x_x_x_x_x_x_x_x_x_x_x_x_x_x_x_x_", role: "member", seen: "not seen since joining", machines: 1 },
    ],
    invites: [{ username: "build-robot-for-the-whole-office", role: "admin", expiresIn: "less than a minute" }] },
];

/**
 * Names no invite may use, as a sample of D235's "reserved and system names". The list the server would enforce is part
 * of the build, not of this mockup.
 */
const RESERVED = new Set(["root", "admin", "daemon", "nobody", "sshd", "system"]);

/** The fixture: read it, change it, and hear about changes. */
export interface PeopleDouble {
  people(): readonly Person[];
  invites(): readonly Invite[];
  /** Places in use: people plus open invites. */
  taken(): number;
  /** Why `username` cannot be invited, as a sentence for the person, or `undefined` when it can. */
  refusal(username: string): string | undefined;
  /** Opens an invite and returns its link, which is never readable again. */
  invite(username: string, role: GivenRole): string;
  /** Replaces an open invite's link; the old one stops working. Returns the new link. */
  renew(username: string): string;
  cancel(username: string): void;
  setRole(username: string, role: GivenRole): void;
  remove(username: string): void;
  /** Puts the fixture into one of the review states. */
  load(id: ScenarioId): void;
  /** Calls `listener` after every change. Returns the function that stops it. */
  onChange(listener: () => void): () => void;
}

/** Makes the fixture, starting in `start`. */
export function createPeopleDouble(start: ScenarioId = "team"): PeopleDouble {
  let people: Person[] = [], invites: Invite[] = [], made = 0;
  const listeners = new Set<() => void>();
  const told = (): void => { for (const run of [...listeners]) run(); };
  const load = (id: ScenarioId): void => {
    const scenario = SCENARIOS.find((s) => s.id === id) ?? SCENARIOS[0]!;
    // Copies, so a change in one visit never leaks into the next time the scenario is picked.
    people = scenario.people.map((p) => ({ ...p }));
    invites = scenario.invites.map((i) => ({ ...i }));
    told();
  };
  /** An invented link on a documentation domain. The secret sits after `#`, where a real one would (grill Q4). */
  const link = (): string => `https://ssh.example.net/#invite=EXAMPLE-ONLY-${String(++made).padStart(2, "0")}-k7Qm2xVd9sLp4TnBw3Rj`;
  load(start);
  return {
    people: () => people,
    invites: () => invites,
    taken: () => people.length + invites.length,
    refusal(username) {
      if (people.some((p) => p.username === username)) return `Someone here already uses ${username}.`;
      if (invites.some((i) => i.username === username)) return `There is already an open invite for ${username}.`;
      if (RESERVED.has(username)) return `${username} is a system account name. Pick another.`;
      return undefined;
    },
    invite(username, role) {
      invites = [...invites, { username, role, expiresIn: "24 hours" }];
      told();
      return link();
    },
    renew(username) {
      invites = invites.map((i) => (i.username === username ? { ...i, expiresIn: "24 hours" } : i));
      told();
      return link();
    },
    cancel(username) { invites = invites.filter((i) => i.username !== username); told(); },
    setRole(username, role) { people = people.map((p) => (p.username === username && p.role !== "owner" ? { ...p, role } : p)); told(); },
    remove(username) { people = people.filter((p) => p.username !== username || p.role === "owner"); told(); },
    load,
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
  };
}
