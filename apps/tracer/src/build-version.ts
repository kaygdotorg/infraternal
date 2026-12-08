/**
 * The build's identity as `build.ts` injected it: the commit id (the output of
 * `git rev-parse HEAD` when the bundle was made), its ISO build time, and the signed release
 * version. They feed Settings, About, and the Add hosts link names the server's release
 * channel from them (#799). Nothing here is hardcoded: a build outside a git checkout reports
 * "dev". The short form is the first seven characters.
 */

/** The full commit id the bundle was built from, injected by `build.ts`. */
declare const __BUILD_COMMIT__: string | undefined;
/** The ISO time the bundle was built, injected by `build.ts`. */
declare const __BUILD_DATE__: string | undefined;
/** The signed release version this bundle shipped in (`edge-…` or `x.y.z`), injected by `build.ts`; empty outside a release. */
declare const __RELEASE_VERSION__: string | undefined;

/** The build's identity: `full` and `short` commit id (`dev` outside a git checkout) and the ISO `built` time. */
export interface BuildVersion {
  short: string;
  full: string;
  /** ISO timestamp of the build; empty when unknown. */
  built: string;
}

/** Reads the commit and date that the build injected. A commit that is not 7 to 40 hexadecimal characters counts as unknown and reads `dev`. */
export function buildVersion(): BuildVersion {
  const full = typeof __BUILD_COMMIT__ === "string" && /^[0-9a-f]{7,40}$/.test(__BUILD_COMMIT__) ? __BUILD_COMMIT__ : "dev";
  const built = typeof __BUILD_DATE__ === "string" ? __BUILD_DATE__ : "";
  return { short: full.slice(0, 7), full, built };
}

/** A signed release channel (D185). */
export type ReleaseChannel = "stable" | "edge";

/**
 * The release channel of the server that served this app, read from the release version the bundle was built for.
 * The server serves the web build signed with its own release, so this is the server's channel. `version` is only for
 * tests. A build outside a release, or a version that is neither `x.y.z` nor `edge-YYYYMMDDTHHMMSSZ`, gives `undefined`.
 */
export function releaseChannel(version: string | undefined = typeof __RELEASE_VERSION__ === "string" ? __RELEASE_VERSION__ : undefined): ReleaseChannel | undefined {
  if (version === undefined) return undefined;
  if (/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version)) return "stable";
  if (/^edge-[0-9]{8}T[0-9]{6}Z$/.test(version)) return "edge";
  return undefined;
}
