// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The browser's side of "Move to a new address" (D478, #784): typed calls to the server's move actions.
 *
 * - The owner checks a new address ({@link checkNewAddress}), starts the move with a passkey tap ({@link startMove}),
 *   reads who still uses the old address ({@link readMoveRoster}) and ends the move with a second tap ({@link endMove}).
 * - On the old address, a signed-in browser asks for a one-use handoff code ({@link startHandoff}) and opens the new
 *   address with it in the fragment; the new address redeems it ({@link redeemHandoff}). The code is the only thing that
 *   crosses: the browser keeps no key between sign-ins, so nothing secret moves with it.
 *
 * Every call is a same-origin POST through {@link post}; the server checks the `Origin` of each one.
 */
import { AuthError, loginWithPasskey, post } from "./auth";

/** The fragment the old address opens the new one with: `#move-handoff=<code>`. */
export const HANDOFF_FRAGMENT = /^#move-handoff=([A-Za-z0-9_-]{43})$/;

/** One person on the move roster: moved once they have a passkey for the new address. */
export interface RosterPerson { id: string; username: string; name: string; moved: boolean }
/** One browser that still has a sign-in on the old address. */
export interface RosterBrowser { username: string; device: string; moved: boolean }
/** One machine: moved once its infraternal agent confirmed the new address. */
export interface RosterMachine { id: string; name: string | null; mode: string; moved: boolean }
/** The move and who and what still uses the old address. */
export interface MoveRoster {
  move: { id: string; previous_origin: string; new_origin: string; state: "open" | "ended" | "cancelled"; started_at: number; ended_at: number | null } | null;
  people: RosterPerson[];
  browsers: RosterBrowser[];
  machines: RosterMachine[];
}

/** The serialized origin of a typed address: `infra.example.org` or `https://infra.example.org/` give `https://infra.example.org`. */
export function originOf(address: string): string | undefined {
  const text = address.trim().toLowerCase();
  if (!text) return undefined;
  try {
    const url = new URL(text.includes("://") ? text : `https://${text}`);
    if (url.protocol !== "https:" || url.username || url.password || (url.pathname !== "/" && url.pathname !== "") || url.search || url.hash) return undefined;
    return url.origin;
  } catch { return undefined; }
}

/** The result of the reachability check of a new address. */
export type AddressCheck =
  | { ok: true }
  | { ok: false; reason: "unreachable" | "other-server" };

/**
 * Checks from this browser that `origin` reaches this very server over HTTPS with a certificate the browser trusts. The
 * new name answers a random nonce with a MAC only this server process can make; this server then confirms the answer.
 * A failure names what to fix: DNS, the certificate or the proxy ("unreachable"), or the name points at another server.
 */
export async function checkNewAddress(origin: string, signal?: AbortSignal): Promise<AddressCheck> {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
  let proof: string;
  try {
    const response = await fetch(`${origin}/.well-known/infraternal-move?nonce=${nonce}`, { mode: "cors", credentials: "omit", cache: "no-store", redirect: "error", ...(signal ? { signal } : {}) });
    if (!response.ok) return { ok: false, reason: "unreachable" };
    const body = await response.json() as { proof?: unknown };
    if (typeof body.proof !== "string") return { ok: false, reason: "other-server" };
    proof = body.proof;
  } catch {
    return { ok: false, reason: "unreachable" };
  }
  const answer = await post<{ same_server: boolean }>("move-check", { nonce, proof }, {}, signal);
  return answer.same_server ? { ok: true } : { ok: false, reason: "other-server" };
}

/** Starts the move to `origin`: one passkey tap bound to this exact address (D478 M5), then the switch. */
export async function startMove(device: string, origin: string): Promise<void> {
  await loginWithPasskey(device, { kind: "server.move.start", address: origin });
  await post("move-start", { address: origin });
}

/** Ends the move (D478 M1, M5): one passkey tap, then the end. `keep` is `"new"` to finish, `"old"` to move back. */
export async function endMove(device: string, keep: "new" | "old"): Promise<void> {
  await loginWithPasskey(device, { kind: "server.move.end", keep });
  await post("move-end", { keep });
}

/** Reads the move and who and what still uses the old address. Owner only. */
export function readMoveRoster(): Promise<MoveRoster> {
  return post<MoveRoster>("move-roster", {});
}

/** On the old address: asks for this browser's one-use handoff code and where to take it. */
export async function startHandoff(): Promise<{ code: string; to: string }> {
  const result = await post<{ code: unknown; to: unknown }>("move-handoff-start", {});
  if (typeof result.code !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(result.code) || typeof result.to !== "string") {
    throw new AuthError("The server sent an invalid handoff. Reload the page and try again.");
  }
  return { code: result.code, to: result.to };
}

/**
 * The address the old page opens with the handoff code. The new origin is the one the server named, and it must be an
 * https origin; the code travels in the fragment, which never reaches any server, and the new page removes it at once.
 */
export function handoffUrl(to: string, code: string): string {
  const origin = originOf(to);
  if (!origin || origin !== to) throw new AuthError("The server named an invalid new address.");
  return `${origin}/#move-handoff=${code}`;
}

/** On the new address: spends the handoff code; the reply sets this address's session cookie. */
export async function redeemHandoff(code: string): Promise<void> {
  await post("move-handoff-redeem", { token: code });
}
