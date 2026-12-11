// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A stand-in for the unlocked infraternal tab's side of Secrets release (#830 B3), for tests and the preview mockup.
 *
 * It is not a copy of the tab's rules: it runs the tab's own guard (`apps/tracer/src/shell/sections/secrets-fill-guard.ts`)
 * over a small list of logins, so the fill flow is tested against exactly what the tab enforces (one-time tickets, one
 * item per release, the origin matched again, nothing when locked or absent) and cannot pass against a looser double.
 * It records every request, so a test can prove nothing else was asked, and its clock can be moved by a test.
 */
import { fillGuardForTests } from "../../../tracer/src/shell/sections/secrets-fill-guard";
import type { SiteRules } from "./match";
import type { CandidatesAnswer, ReleaseAnswer, ReleaseRequest, SecretsRelease } from "./release";
import type { SuffixList } from "./suffix-list";

/** One stored login as the double holds it. `otp` is the code it gives for now. */
export interface DoubleItem {
  readonly ref: string;
  readonly title: string;
  readonly username?: string;
  readonly password?: string;
  readonly otp?: string;
  readonly urls: readonly string[];
}

/** The double, with its state, its record of requests and its clock open to the test. */
export interface ReleaseDouble extends SecretsRelease {
  status: "absent" | "locked" | "ready";
  readonly requests: string[];
  /** Milliseconds on the double's clock; a test moves it forward to expire tickets. */
  now: number;
}

/** Makes a double holding `items`, ready unless told otherwise. */
export function releaseDouble(items: readonly DoubleItem[], options: { suffixes?: SuffixList; rules?: SiteRules; status?: ReleaseDouble["status"] } = {}): ReleaseDouble {
  const match = { ...(options.suffixes ? { suffixes: options.suffixes } : {}), ...(options.rules ? { rules: options.rules } : {}) };
  const guard = fillGuardForTests({
    status: () => double.status,
    logins: () => items.map((item) => ({ ref: item.ref, title: item.title, username: item.username ?? "", urls: item.urls, hasCode: item.otp !== undefined })),
    values: (ref) => {
      const item = items.find((entry) => entry.ref === ref);
      return item && {
        ...(item.username !== undefined ? { username: item.username } : {}),
        ...(item.password !== undefined ? { password: item.password } : {}),
        ...(item.otp !== undefined ? { otp: item.otp } : {}),
      };
    },
  }, { match, now: () => double.now });
  const double: ReleaseDouble = {
    status: options.status ?? "ready",
    requests: [],
    now: 0,
    async candidates(origin): Promise<CandidatesAnswer> {
      double.requests.push(`candidates ${origin}`);
      return guard.candidates(origin);
    },
    async release(request: ReleaseRequest): Promise<ReleaseAnswer> {
      double.requests.push(`release ${request.origin} ${request.ref}`);
      return guard.release(request);
    },
  };
  return double;
}
