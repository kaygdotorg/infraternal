/**
 * The offline shell worker (#769 F1): it keeps every public file of the current release on the device and answers the
 * app from there first, so the app opens at once with no network, with the server down, and on a network that
 * accepts connections but never answers ("lie-fi"), where a network-first worker left the page blank for 12 s or more.
 *
 * How it works:
 *
 * - **The list.** The build writes the release's file list and version as the first statement of this file
 *   (`precache.ts`). The cache is named after that version: `infraternal-shell-<version>`.
 * - **Install** fetches every listed file into a new cache, all or nothing. A file that fails leaves the install failed
 *   and the old worker in charge; the browser tries again on a later navigation.
 * - **Updates** need no timer. The browser checks this script on every navigation; a new release has a new list, so a
 *   new worker installs in the background and then waits. It takes over at the next navigation when no other window
 *   of the app is open (see {@link promoteWaiting}), or when the last window closes. It never takes over under a page
 *   that is still running, so old and new chunks never mix.
 * - **Activate** deletes every older shell cache, and the cache of the earlier network-first worker. Each navigation
 *   repeats that clean-up when no newer worker is installing or waiting: in Safari an old cache can outlive the
 *   activate step (seen on desktop Safari 26, J1864), and a stale copy of every file must not stay on the device.
 * - **Fetch** answers a listed file from the cache, opening an app page from the cached `/`, and only asks the network
 *   when the file is not there. Requests to the server's interfaces (`/auth`, `/v1`, `/remote`) are never touched, so
 *   no account data is ever stored here (D312).
 *
 * What wakes it up: only the page's own requests and navigations, and the browser's install and activate events.
 * There is no polling, no periodic or background sync and no timer (owner battery rule, 2026-12-02).
 */
/// <reference lib="webworker" />
import { shellKey } from "./offline-shell-routes";

/** The worker's global, with the list the build put at the top of the file. */
const worker = globalThis as unknown as ServiceWorkerGlobalScope & { __infraternalPrecache?: unknown };

/** Every shell cache name starts with this; activate deletes the ones that are not this release's. */
const cachePrefix = "infraternal-shell-";
/** The cache of the earlier worker, which kept only files a signed-in page had used; deleted on activate. */
const legacyCaches = ["infraternal-drawing-v1"];

/** The build's list, checked: a version of 16 hex digits and root-relative paths. A worker built without one keeps nothing. */
const precache = ((): { version: string; paths: string[] } => {
  const value = worker.__infraternalPrecache;
  if (value && typeof value === "object" && "version" in value && "paths" in value && typeof value.version === "string" && /^[0-9a-f]{16}$/.test(value.version) && Array.isArray(value.paths)) {
    return { version: value.version, paths: value.paths.filter((path): path is string => typeof path === "string" && path.startsWith("/")) };
  }
  return { version: "unlisted", paths: [] };
})();
/** This release's cache. */
const cacheName = `${cachePrefix}${precache.version}`;
/** The listed paths, for routing. */
const listed: ReadonlySet<string> = new Set(precache.paths);

worker.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    if (precache.paths.length === 0) return;
    const cache = await caches.open(cacheName);
    // `no-cache` revalidates with the server, so a stale copy in the browser's HTTP cache never enters this release's
    // cache. Content-hashed files answer from the HTTP cache anyway: their bytes can never differ.
    await cache.addAll(precache.paths.map((path) => new Request(path, { cache: "no-cache", credentials: "same-origin" })));
  })());
});

/** Deletes every shell cache that is not this release's, and the earlier worker's cache. */
async function deleteOldCaches(): Promise<void> {
  for (const name of await caches.keys()) {
    if ((name.startsWith(cachePrefix) && name !== cacheName) || legacyCaches.includes(name)) await caches.delete(name);
  }
}

worker.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    await deleteOldCaches();
    await worker.clients.claim();
  })());
});

// A page or the worker that is being replaced asks a waiting worker to take over (see promoteWaiting).
worker.addEventListener("message", (event) => {
  const value: unknown = event.data;
  if (value && typeof value === "object" && "type" in value && value.type === "take-over") event.waitUntil(worker.skipWaiting());
});

/**
 * Lets a waiting worker of a newer release take over now, when the navigation that is starting is the only window of
 * the app: a reload of the only tab, or the first tab after all were closed. Returns the waiting release's cache name
 * when it did, so this navigation is answered with the new release's page. With another window open nothing changes:
 * that window still runs the old code and may still load old chunks, which only the old cache holds.
 */
async function promoteWaiting(): Promise<string | undefined> {
  const waiting = worker.registration.waiting;
  if (!waiting) return undefined;
  const windows = await worker.clients.matchAll({ type: "window" });
  if (windows.length > 1) return undefined;
  const newer = (await caches.keys()).find((name) => name.startsWith(cachePrefix) && name !== cacheName);
  if (!newer) return undefined;
  waiting.postMessage({ type: "take-over" });
  return newer;
}

/**
 * The cached answer for `key`: this release's cache first, then any other shell cache. The second look covers the
 * moment a newer worker is taking over: the new page's first requests can still reach this worker. Lookups go through
 * `caches.match` with a cache name, never `caches.open`, because opening a cache creates it again if a newer worker
 * has just deleted it.
 */
async function cached(key: string, preferred: string): Promise<Response | undefined> {
  const own = await caches.match(key, { cacheName: preferred });
  if (own) return own;
  for (const name of await caches.keys()) {
    if (name === preferred || !name.startsWith(cachePrefix)) continue;
    const hit = await caches.match(key, { cacheName: name });
    if (hit) return hit;
  }
  return undefined;
}

worker.addEventListener("fetch", (event) => {
  const key = shellKey(event.request, worker.location.origin, listed);
  if (key === undefined) return;
  const navigation = event.request.mode === "navigate";
  const answer = (async () => {
    const preferred = (navigation ? await promoteWaiting().catch(() => undefined) : undefined) ?? cacheName;
    const hit = await cached(key, preferred).catch(() => undefined);
    // Not cached yet (the install is still running, or failed): the network, exactly as without a worker.
    return { response: hit ?? await fetch(event.request), promoted: preferred !== cacheName };
  })();
  event.respondWith(answer.then(({ response }) => response));
  // After answering a navigation, and only while no newer worker is installing or waiting (its cache must stay), clear
  // out older caches that survived their activate step.
  if (navigation) {
    event.waitUntil(answer.then(async ({ promoted }) => {
      const { installing, waiting } = worker.registration;
      if (!promoted && !installing && !waiting) await deleteOldCaches();
    }).catch(() => undefined));
  }
});
