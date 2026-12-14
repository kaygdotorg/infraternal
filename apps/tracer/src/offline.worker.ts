/**
 * The offline shell worker (#769 F1): it keeps every public file of the current release on the device and answers the
 * app from there first, so the app opens at once with no network, with the server down, and on a network that
 * accepts connections but never answers ("lie-fi"), where a network-first worker left the page blank for 12 s or more.
 *
 * How it works:
 *
 * - **The list.** The build writes the release's file list and version as the first statement of this file
 *   (`precache.ts`). The cache is named after that version: `infraternal-shell-<version>`.
 * - **Install** fills a new cache with every listed file, all or nothing. A hashed file (its name carries a hash of its
 *   bytes) is copied from an earlier shell cache when one has it, else fetched normally; every other file is
 *   revalidated with the server. A file that fails, or that came through a redirect, fails the install and leaves the old
 *   worker in charge; the browser tries again on a later navigation.
 * - **Updates** need no timer. The browser checks this script on every navigation; a new release has a new list, so a
 *   new worker installs in the background and then waits. It takes over at the next navigation that sees at most one
 *   window of the app (see {@link promoteWaiting}), or when the last window closes. That one window may be a tab that
 *   still runs the earlier release: a navigation cannot tell a reload from a new tab opened next to one old tab (J1875
 *   R1). So the earlier caches stay, and a hashed file that is not in this release's list is looked up in them before
 *   the network. A tab that runs an earlier release therefore keeps loading its own lazy chunks, also offline.
 * - **Clean-up.** Earlier shell caches, and the cache of the first network-first worker, are deleted only when no
 *   window of the app exists, the one moment no tab can still need them: at activate when there is none, and at a
 *   navigation that finds none (a cold start) while no newer worker is installing or waiting. An activate that finds
 *   windows keeps only this release and the one before it (see {@link capOldCaches}).
 * - **Fetch** answers a listed file from the cache, opening an app page from the cached `/`, and only asks the network
 *   when the file is not there. Requests to the server's interfaces (`/auth`, `/v1`, `/remote`) are never touched, so
 *   no account data is ever stored here (D312).
 * - **Fonts kept on first use** (#1005). The shell holds the page font and the default terminal font only; keeping all
 *   26 terminal families put 1.7 MB most people never pick into every device's first download, and pushed the release
 *   shell (which adds the Secrets module) over its 8 MiB budget. The build lists the other families' face files
 *   separately (`fonts`). The first fetch of one is stored in {@link fontCache}, a single cache that outlives releases,
 *   and later fetches are answered from it, also offline. Install revalidates every listed font already on the device
 *   (from that cache, or from an earlier shell that still held all fonts) into it, best effort: an update never makes a
 *   font that worked offline stop working, and never keeps a stale copy of a font that changed. A font that was never
 *   fetched is not on the device; the page does not ask for it while offline and draws its fallback (`loadFont`).
 *
 * It also shows push notifications for approvals, phone joins and finished commands (#770), and opens the right window
 * when one is tapped (see the end of this file).
 *
 * What wakes it up: only the page's own requests and navigations, the browser's install and activate events, and a push
 * message or notification tap the browser delivers. There is no polling, no periodic or background sync and no timer
 * (owner battery rule, 2026-12-02).
 */
/// <reference lib="webworker" />
import { hashedName, keepable, olderReleaseKey, runtimeFontKey, shellKey } from "./offline-shell-routes";

/** The worker's global, with the list the build put at the top of the file. */
const worker = globalThis as unknown as ServiceWorkerGlobalScope & { __infraternalPrecache?: unknown };

/** Every shell cache name starts with this; activate deletes the ones that are not this release's. */
const cachePrefix = "infraternal-shell-";
/** The cache of the earlier worker, which kept only files a signed-in page had used; deleted on activate. */
const legacyCaches = ["infraternal-drawing-v1"];

/** Root-relative paths from an unchecked list value; anything else is dropped. */
const rootPaths = (value: unknown): string[] => Array.isArray(value) ? value.filter((path): path is string => typeof path === "string" && path.startsWith("/")) : [];

/**
 * The build's list, checked: a version of 16 hex digits, the shell's root-relative paths, and the fonts kept on first use
 * (absent from a list built before #1005: none). A worker built without a list keeps nothing.
 */
const precache = ((): { version: string; paths: string[]; fonts: string[] } => {
  const value = worker.__infraternalPrecache;
  if (value && typeof value === "object" && "version" in value && "paths" in value && typeof value.version === "string" && /^[0-9a-f]{16}$/.test(value.version) && Array.isArray(value.paths)) {
    return { version: value.version, paths: rootPaths(value.paths), fonts: "fonts" in value ? rootPaths(value.fonts) : [] };
  }
  return { version: "unlisted", paths: [], fonts: [] };
})();
/** This release's cache. */
const cacheName = `${cachePrefix}${precache.version}`;
/** The listed paths, for routing. */
const listed: ReadonlySet<string> = new Set(precache.paths);
/** The fonts this release keeps on first use, for routing. */
const runtimeFonts: ReadonlySet<string> = new Set(precache.fonts);
/**
 * The cache of fonts kept on first use. One cache for every release, so a font used once stays on the device across
 * updates; its name does not start with {@link cachePrefix}, so the shell clean-up never deletes it. Install keeps it
 * current and activate drops the fonts a release no longer lists.
 */
const fontCache = "infraternal-fonts";

/** How many files install fetches at once: about what a browser opens to one server anyway. */
const INSTALL_PARALLEL = 6;

/** The other shell caches, newest first (`caches.keys()` lists caches in the order they were made). */
async function otherShellCaches(): Promise<string[]> {
  return (await caches.keys()).filter((name) => name.startsWith(cachePrefix) && name !== cacheName).reverse();
}

/**
 * The response to keep for `path`. A hashed file is copied from an earlier shell cache when one holds it (no download:
 * the same name is the same bytes), else fetched with the browser's normal cache rules. Every other file is
 * revalidated (`no-cache`), so a stale copy in the HTTP cache never enters this release. A failed, redirected or
 * opaque answer throws: a redirected page would be refused for a navigation, and install must be all or nothing.
 */
async function shellFile(path: string, earlier: readonly string[]): Promise<Response> {
  if (hashedName(path)) {
    for (const name of earlier) {
      const copy = await caches.match(path, { cacheName: name });
      if (copy) return copy;
    }
  }
  const response = await fetch(new Request(path, { cache: hashedName(path) ? "default" : "no-cache", credentials: "same-origin" }));
  if (!response.ok || response.redirected || response.type !== "basic") throw new Error(`shell file ${path}: ${response.status}${response.redirected ? " (redirected)" : ""}`);
  return response;
}

worker.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    if (precache.paths.length === 0) return;
    const earlier = await otherShellCaches();
    const files: [string, Response][] = [];
    let next = 0;
    // A few fetches at a time; the first failure rejects, and nothing is written until every file has arrived.
    await Promise.all(Array.from({ length: INSTALL_PARALLEL }, async () => {
      while (next < precache.paths.length) {
        const path = precache.paths[next++]!;
        files.push([path, await shellFile(path, earlier)]);
      }
    }));
    const cache = await caches.open(cacheName);
    await Promise.all(files.map(([path, response]) => cache.put(path, response)));
    await carryFonts(earlier);
  })());
});

/**
 * Revalidates into {@link fontCache} every font this release keeps on first use that is already on the device: in that
 * cache, or in an earlier shell cache (a shell built before #1005 held every font, and it is deleted once this release
 * takes over). Each one is fetched again with `no-cache`, which costs a `304` when it did not change, so a copy never
 * outlives a change to its font. Best effort, after the shell is written: a font that fails stays as it was (a kept copy
 * stays, a missing one stays missing) and install still succeeds; install runs online, so this is rare.
 */
async function carryFonts(earlier: readonly string[]): Promise<void> {
  const onDevice: string[] = [];
  for (const path of runtimeFonts) {
    for (const name of [fontCache, ...earlier]) {
      if (await caches.match(path, { cacheName: name }).catch(() => undefined)) { onDevice.push(path); break; }
    }
  }
  if (onDevice.length === 0) return;
  const fonts = await caches.open(fontCache);
  let next = 0;
  await Promise.all(Array.from({ length: INSTALL_PARALLEL }, async () => {
    while (next < onDevice.length) {
      const path = onDevice[next++]!;
      try {
        const response = await fetch(new Request(path, { cache: "no-cache", credentials: "same-origin" }));
        if (keepable(response)) await fonts.put(path, response);
      } catch { /* left as it was; see above */ }
    }
  }));
}

/**
 * Drops the fonts this release no longer lists from {@link fontCache}. Skipped by a worker built without a list, which
 * would otherwise empty it. A tab of an earlier release that asks for a dropped font gets it from the network.
 */
async function pruneFonts(): Promise<void> {
  if (precache.paths.length === 0 || !await caches.has(fontCache)) return;
  const fonts = await caches.open(fontCache);
  for (const request of await fonts.keys()) {
    if (!runtimeFonts.has(new URL(request.url).pathname)) await fonts.delete(request);
  }
}

/**
 * The answer for a font kept on first use (`path`): the kept copy, else the network. A complete answer from the network is
 * also stored; `stored` settles when it is, so the fetch event can wait for it. A network failure rejects, which the page
 * sees as the same failed request it would get with no worker.
 */
async function fontFile(path: string, request: Request): Promise<{ response: Response; stored: Promise<void> }> {
  const hit = await caches.match(path, { cacheName: fontCache }).catch(() => undefined);
  if (hit) return { response: hit, stored: Promise.resolve() };
  const response = await fetch(request);
  if (!keepable(response)) return { response, stored: Promise.resolve() };
  const copy = response.clone();
  return { response, stored: caches.open(fontCache).then((fonts) => fonts.put(path, copy)) };
}

/** True when no window of the app exists, so no tab can still use an earlier release's files. */
async function noWindows(): Promise<boolean> {
  return (await worker.clients.matchAll({ type: "window", includeUncontrolled: true })).length === 0;
}

/** Deletes every shell cache that is not this release's, and the earlier worker's cache. Call only when {@link noWindows}. */
async function deleteOldCaches(): Promise<void> {
  for (const name of await caches.keys()) {
    if ((name.startsWith(cachePrefix) && name !== cacheName) || legacyCaches.includes(name)) await caches.delete(name);
  }
}

/**
 * Deletes the shell caches older than the release just before this one, which a window that is open may still need.
 * A tab that is kept open and only reloaded otherwise keeps one cache per release (about 6 MB each) until the next
 * cold start (J1885). A tab that skipped a whole release without a reload loses its earlier chunks here; that is rare
 * and only costs it a reload. Caches made after this one (a later release installing now) are never touched.
 */
async function capOldCaches(): Promise<void> {
  const shells = (await caches.keys()).filter((name) => name.startsWith(cachePrefix));
  const own = shells.indexOf(cacheName);
  for (const name of own > 0 ? shells.slice(0, own - 1) : []) await caches.delete(name);
}

worker.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    if (await noWindows()) await deleteOldCaches();
    else await capOldCaches();
    await pruneFonts().catch(() => undefined);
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
  // The newest other cache is the waiting release's: an older one left over must never answer the take-over (J1875 R2).
  const [newer] = await otherShellCaches();
  if (!newer) return undefined;
  waiting.postMessage({ type: "take-over" });
  return newer;
}

/**
 * The cached answer for `key`: the `preferred` cache first, then the other shell caches, newest first. The second look
 * covers the moment a newer worker is taking over (the new page's first requests can still reach this worker) and a
 * tab that still runs an earlier release. Lookups go through `caches.match` with a cache name, never `caches.open`,
 * because opening a cache creates it again if a newer worker has just deleted it.
 */
async function cached(key: string, preferred: string): Promise<Response | undefined> {
  const own = await caches.match(key, { cacheName: preferred });
  if (own) return own;
  for (const name of (await caches.keys()).filter((other) => other.startsWith(cachePrefix) && other !== preferred).reverse()) {
    const hit = await caches.match(key, { cacheName: name });
    if (hit) return hit;
  }
  return undefined;
}

worker.addEventListener("fetch", (event) => {
  const older = olderReleaseKey(event.request, worker.location.origin, listed);
  if (older !== undefined) {
    // An earlier release's hashed file (a tab that still runs it): its cache, else the network.
    event.respondWith(cached(older, cacheName).catch(() => undefined).then((hit) => hit ?? fetch(event.request)));
    return;
  }
  const font = runtimeFontKey(event.request, worker.location.origin, runtimeFonts);
  if (font !== undefined) {
    // A terminal font the shell leaves out: the kept copy, else the network, keeping what arrives (#1005).
    const answer = fontFile(font, event.request);
    event.respondWith(answer.then(({ response }) => response));
    event.waitUntil(answer.then(({ stored }) => stored).catch(() => undefined));
    return;
  }
  const key = shellKey(event.request, worker.location.origin, listed);
  if (key === undefined) return;
  const navigation = event.request.mode === "navigate";
  // Asked now, before the new page exists as a window: afterwards it would count itself.
  const coldStart = navigation ? noWindows().catch(() => false) : Promise.resolve(false);
  const answer = (async () => {
    const preferred = (navigation ? await promoteWaiting().catch(() => undefined) : undefined) ?? cacheName;
    const hit = await cached(key, preferred).catch(() => undefined);
    // Not cached yet (the install is still running, or failed): the network, exactly as without a worker.
    return { response: hit ?? await fetch(event.request), promoted: preferred !== cacheName };
  })();
  event.respondWith(answer.then(({ response }) => response));
  // After answering a navigation that found no window (a cold start), and only while no newer worker is installing or
  // waiting (its cache must stay), clear out earlier caches: no tab can need them any more.
  if (navigation) {
    event.waitUntil(answer.then(async ({ promoted }) => {
      const { installing, waiting } = worker.registration;
      if (!promoted && !installing && !waiting && await coldStart) await deleteOldCaches();
    }).catch(() => undefined));
  }
});

/**
 * The notice words the server sends (#770) and the title this worker shows for each. The titles live here, not in the
 * payload: a message the server did not write (for example from a stolen signing key) can only show these words.
 */
const PUSH_TITLES = {
  approval: "Approval needed",
  "device-join": "A phone wants to join",
  finished: "Command finished",
} as const;
/** A tap id: what the server hands out (16 random bytes, base64url), with room to spare. */
const PUSH_ID = /^[A-Za-z0-9_-]{1,64}$/;
/** One notice word from {@link PUSH_TITLES}. */
type PushNotice = keyof typeof PUSH_TITLES;
/**
 * One push message as the server sends it (#770): a notice word and a random tap id. It never holds a title, a host
 * name, a command or a link secret; the signed-in app asks the server where the id leads. Any other field is ignored.
 */
interface PushMessage { kind: PushNotice; id: string }
/** Read a push payload, or `undefined` when it is not the shape above. */
function pushMessage(data: PushMessageData | null): PushMessage | undefined {
  try {
    const value: unknown = data?.json();
    if (!value || typeof value !== "object") return undefined;
    const { kind, id } = value as Record<string, unknown>;
    if (typeof kind !== "string" || !Object.hasOwn(PUSH_TITLES, kind) || typeof id !== "string") return undefined;
    if (!PUSH_ID.test(id)) return undefined;
    return { kind: kind as PushNotice, id };
  } catch { return undefined; }
}
/**
 * The notification tag: one per event, so a repeat of the same id replaces and never stacks. Every phone-join alert
 * shares one tag, so a burst of join requests shows one alert, not a pile.
 */
function pushTag(message: PushMessage): string {
  return message.kind === "device-join" ? "approval:device-join" : `${message.kind}:${message.id}`;
}
// Every push shows a notification: browsers revoke a subscription whose pushes stay silent.
worker.addEventListener("push", (event) => {
  const message = pushMessage(event.data);
  event.waitUntil(worker.registration.showNotification(message ? PUSH_TITLES[message.kind] : "infraternal", {
    tag: message ? pushTag(message) : "infraternal",
    data: message ? { id: message.id } : {},
    icon: "/icons/dark-192.png",
  }));
});
// A tap focuses an open app window and hands it the id, or opens the app at `/#push=<id>`.
worker.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data: unknown = event.notification.data;
  // Checked again here, not only when the push arrived: the id goes into a URL, and a notification's data is only as
  // trustworthy as whatever showed it.
  const id = data && typeof data === "object" && "id" in data && typeof data.id === "string" && PUSH_ID.test(data.id) ? data.id : undefined;
  const url = new URL(id ? `/#push=${id}` : "/", worker.location.origin).href;
  event.waitUntil((async () => {
    const windows = await worker.clients.matchAll({ type: "window", includeUncontrolled: true });
    const open = windows.find((client) => new URL(client.url).origin === worker.location.origin);
    if (open) {
      await open.focus();
      if (id) open.postMessage({ type: "push-open", id });
      return;
    }
    await worker.clients.openWindow(url);
  })());
});
