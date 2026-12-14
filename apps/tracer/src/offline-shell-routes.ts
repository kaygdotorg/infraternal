/**
 * Which cached file answers a request, for the offline shell worker (`offline.worker.ts`, #769 F1).
 *
 * Kept apart from the worker so the rules can be tested without a browser. The rules:
 *
 * - Only `GET` requests to this origin are ever answered from the cache.
 * - A file in the build's list (`precache.json`) is answered by that same file. Its query string must be empty: the
 *   app never adds one to a shell file, and a request with one is something else (a cache-busting probe, a tool).
 * - Opening a page of the app (a navigation to a path with no file extension) is answered by the app page `/`, which
 *   is what the server would send too. Paths of the server's own interfaces are never treated as app pages.
 * - Opening a Docs page `/docs/<slug>/` is answered by that page's `index.html`, when the build listed it.
 * - A hashed file that is not listed (an earlier release's chunk, asked for by a tab that still runs it) may be
 *   answered from an earlier release's cache: see {@link olderReleaseKey}.
 * - A terminal font the shell leaves out (the build's `fonts` list, #1005) is kept the first time the page fetches it
 *   and answered from that copy afterwards: see {@link runtimeFontKey}.
 * - Everything else (`/auth/*`, `/v1/*`, `/remote/*`, the worker itself, anything not listed) goes to the network
 *   untouched, so account data never enters the cache.
 */

/** Path prefixes of the server's interfaces. Requests under them are never answered from the shell cache. */
export const NETWORK_ONLY_PREFIXES = ["/auth/", "/v1/", "/remote/", "/health", "/__"] as const;

/** The parts of a request the routing needs; a real `Request` and a test's plain object both fit. */
export interface ShellRequest {
  /** The absolute URL. */
  url: string;
  /** `GET`, `POST`, ... */
  method: string;
  /** `navigate` for opening a page, otherwise `cors`, `no-cors`, `same-origin`. */
  mode: string;
}

/**
 * The path of the cached file that answers `request`, or `undefined` when the request must go to the network.
 * @param request the request the page made
 * @param origin this site's origin (`self.location.origin` in the worker)
 * @param listed the build's list of cached paths
 */
export function shellKey(request: ShellRequest, origin: string, listed: ReadonlySet<string>): string | undefined {
  if (request.method !== "GET") return undefined;
  let url: URL;
  try { url = new URL(request.url); } catch { return undefined; }
  if (url.origin !== origin) return undefined;
  const path = url.pathname;
  if (NETWORK_ONLY_PREFIXES.some((prefix) => path.startsWith(prefix))) return undefined;
  if (request.mode === "navigate") {
    if (path.startsWith("/docs/") || path === "/docs") {
      const page = path.endsWith("/") ? `${path}index.html` : undefined;
      return page && listed.has(page) ? page : undefined;
    }
    const last = path.slice(path.lastIndexOf("/") + 1);
    if (!last.includes(".")) return listed.has("/") ? "/" : undefined;
  }
  if (url.search) return undefined;
  return listed.has(path) && path !== "/" ? path : undefined;
}

/**
 * True when `path` names a file whose name carries a hash of its bytes, so the same name always means the same bytes:
 * Bun's `/chunk-<8 letters or digits>.js`, the terminal engine `/ghostty-vt-<8>.wasm`, and the build's fingerprinted
 * `<stem>.<10 hex digits>.<js|css|woff2|wasm>` in any folder. Kept in step with `immutable_name` in
 * `crates/infraternal-server/src/web_assets.rs` and `FINGERPRINTED_NAME` in `fingerprint.ts`.
 */
export function hashedName(path: string): boolean {
  return /^\/chunk-[A-Za-z0-9]{8}\.js$/.test(path) || /^\/ghostty-vt-[A-Za-z0-9]{8}\.wasm$/.test(path) || /\/[^/]+\.[0-9a-f]{10}\.(?:js|css|woff2|wasm)$/.test(path);
}

/**
 * The path of a hashed file that is not in this release's list but may be in an earlier release's cache, or
 * `undefined`. A tab that still runs the previous release asks for its own lazily loaded chunks by their old names;
 * the worker looks those up in the other shell caches before the network (#769, J1875 R1). Same limits as
 * {@link shellKey}: `GET`, this origin, no query, never a server interface.
 */
export function olderReleaseKey(request: ShellRequest, origin: string, listed: ReadonlySet<string>): string | undefined {
  if (request.method !== "GET" || request.mode === "navigate") return undefined;
  let url: URL;
  try { url = new URL(request.url); } catch { return undefined; }
  if (url.origin !== origin || url.search) return undefined;
  const path = url.pathname;
  if (NETWORK_ONLY_PREFIXES.some((prefix) => path.startsWith(prefix)) || listed.has(path)) return undefined;
  return hashedName(path) ? path : undefined;
}

/**
 * The path of a terminal font the offline worker keeps on first use, or `undefined`. The offline shell holds only the
 * page font and the default terminal font; every other family's face files are in the build's `fonts` list instead
 * (precache.ts, #1005). The worker answers such a request from its font cache, and otherwise fetches it and keeps the
 * copy, so a font used once online also draws offline. Same limits as {@link shellKey}: `GET`, this origin, no query.
 * Only a listed path qualifies, so nothing else (and no account data) can enter that cache this way.
 * @param request the request the page made
 * @param origin this site's origin
 * @param fonts the build's list of fonts kept on first use
 */
export function runtimeFontKey(request: ShellRequest, origin: string, fonts: ReadonlySet<string>): string | undefined {
  if (request.method !== "GET" || request.mode === "navigate") return undefined;
  let url: URL;
  try { url = new URL(request.url); } catch { return undefined; }
  if (url.origin !== origin || url.search) return undefined;
  return fonts.has(url.pathname) ? url.pathname : undefined;
}

/**
 * Whether a fetched response may be kept: a complete (`200`), same-origin (`basic`) answer that did not come through a
 * redirect. A partial, opaque or redirected answer is passed to the page but never stored.
 */
export function keepable(response: { status: number; type: string; redirected: boolean }): boolean {
  return response.status === 200 && response.type === "basic" && !response.redirected;
}
