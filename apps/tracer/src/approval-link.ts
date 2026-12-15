/**
 * Reads a device-approval link out of the address bar, once, before the first request (D311, #263).
 *
 * Three link forms exist and they are kept apart on purpose:
 * - `?device_code=<code>` is the CLI sign-in link (unchanged);
 * - `#join=<code>` is the "add this machine" link that `infraternal up` shows as a QR code. The code sits in the
 *   fragment because a browser never sends the fragment to the server: it cannot reach an access log, a proxy or a
 *   Referer header. The page reads it, takes it out of the address bar, and keeps it in memory only;
 * - `#waiting=<entry>` names an entry of the list of waiting devices (#580); the Inbox opens it. It names the same
 *   kind of request as a join link and, like one, approves nothing without the passkey.
 *
 * The caller replaces the URL with `cleaned` before it issues any request; a link that cannot be cleared is refused.
 */
import type { OwnedJoinLink } from "./approval-screen";
import { joinFragmentKind } from "./join-link";

export type ApprovalKind = "sign_in" | "join_machine";

/** An error still names the kind of link it came from, so the failure screen speaks about the right thing. */
export type ApprovalLink =
  /**
   * `listed` marks `code` as an entry of the waiting list rather than a user code. `owned` is set for a host's join
   * link (`#join=<code>&k=<key>`, contracts/join-link.md §3, read by `join-link.ts`, never by this module): it holds
   * the secret until the approval screen takes it, and `code` must never be approved without it (#801).
   */
  | { code: string; kind: ApprovalKind; listed?: true; owned?: OwnedJoinLink }
  | { error: string; kind: ApprovalKind }
  | undefined;

export interface ApprovalLinkRead {
  link: ApprovalLink;
  /** The address to put back (path, query and fragment without the approval code), or undefined when there was none. */
  cleaned: string | undefined;
}

const MORE_THAN_ONE_SIGN_IN = "This sign-in link has more than one code. Ask the person who started it to run infraternal sign-in again.";
/** The message shown when a join link carries more than one code. */
const MORE_THAN_ONE_JOIN = "This link has more than one code. Run infraternal up again on the device you want to add.";

/** Read the approval link in `location`, if any, and say what the address must be changed to. */
export function readApprovalLink(location: Pick<URL, "pathname" | "search" | "hash">): ApprovalLinkRead {
  const query = new URLSearchParams(location.search);
  // The fragment is read here only when the one classifier calls it exactly the older form (#801). Anything
  // else is a host link's business (`takeStrictJoinFragment`) or no approval at all, and stays out of this reader, so
  // `#?join=<code>&extra=x` can't come in as a phone link through a form decoder's leniency.
  const legacy = joinFragmentKind(location.hash) === "legacy";
  const fragment = new URLSearchParams(legacy ? location.hash.slice(1) : "");
  const signIn = query.getAll("device_code");
  const join = fragment.getAll("join");
  const waiting = fragment.getAll("waiting");
  if (signIn.length === 0 && join.length === 0 && waiting.length === 0) return { link: undefined, cleaned: undefined };

  query.delete("device_code");
  fragment.delete("join");
  fragment.delete("waiting");
  const search = query.size > 0 ? `?${query}` : "";
  const hash = legacy ? (fragment.size > 0 ? `#${fragment}` : "") : location.hash;
  const cleaned = `${location.pathname}${search}${hash}`;

  if (waiting.length > 0) {
    if (waiting.length > 1 || join.length > 0 || signIn.length > 0) return { link: { error: MORE_THAN_ONE_JOIN, kind: "join_machine" }, cleaned };
    return { link: { code: waiting[0] ?? "", kind: "join_machine", listed: true }, cleaned };
  }
  if (join.length > 1) return { link: { error: MORE_THAN_ONE_JOIN, kind: "join_machine" }, cleaned };
  if (signIn.length > 1) return { link: { error: MORE_THAN_ONE_SIGN_IN, kind: "sign_in" }, cleaned };
  if (join.length === 1 && signIn.length === 1) return { link: { error: MORE_THAN_ONE_JOIN, kind: "join_machine" }, cleaned };
  if (join.length === 1) return { link: { code: join[0] ?? "", kind: "join_machine" }, cleaned };
  return { link: { code: signIn[0] ?? "", kind: "sign_in" }, cleaned };
}
