// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How setup's last step reads the join link of the server's own computer (#901 G4, paper r4 §6.6, D512, D533).
 *
 * The step accepts a link only from the person: one they paste into its field, or one they open in this tab. It never
 * asks the server which joins are waiting, and never offers, suggests or picks one the server says is "from this
 * computer". The link is the whole check. Its fragment carries the one-time secret `s`, which browsers never send to
 * the server (contracts/join-link.md §1), so a server can't make a link that passes for a key of its own.
 *
 * The link is parsed with slice b's exact parser, {@link parseJoinLink}: `<origin>/#join=<code>&k=<secret>` for this
 * page's own origin and nothing else. The field's text is read as it is, untrimmed: contract §3 allows no whitespace,
 * so a link with a space around it is refused and the person copies it again (#901 G4 review P3).
 */
import { JOIN_LINK_LIFETIME_MS, parseJoinLink } from "./join-link";

/**
 * A link the step accepted: the request's user code and the 32-byte secret, which the caller must zero once used.
 * `deadline` (a `Date.now()` time) is when the page stops keeping the secret, {@link JOIN_LINK_LIFETIME_MS} after the
 * step read the link.
 */
export interface StepLink {
  code: string;
  secret: Uint8Array;
  deadline: number;
}

/**
 * Read the step's field as a join link for `origin` (the page's own `location.origin`). Returns undefined for anything
 * that is not exactly such a link, including a join link for another server. A refused parse holds no secret.
 */
export function readStepLink(text: string, origin: string): StepLink | undefined {
  const link = parseJoinLink(text, origin);
  return "error" in link ? undefined : { code: link.userCode, secret: link.secret, deadline: Date.now() + JOIN_LINK_LIFETIME_MS };
}
