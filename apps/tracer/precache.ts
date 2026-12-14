/**
 * The offline shell list (#769 F1): the build's record of every file the service worker keeps, so the app opens from the
 * device even when the network is gone or never answers.
 *
 * What it does, once the rest of the build has written `dist/`:
 *
 * 1. Lists every file a page of this release can load: the page itself (kept under `/`), every script and chunk, the
 *    style sheets, the page fonts and the default terminal font (see "Fonts" below), the WebAssembly, the icons and
 *    manifest, the search binding, the licences and the Docs pages and their data.
 * 2. Refuses the build when the list is larger than {@link SHELL_BUDGET_BYTES}, so the offline copy cannot grow
 *    unnoticed (owner budget, 8 MiB, research/offline-first/REPORT.md section 3.1).
 * 3. Lists the other terminal fonts' face files apart (`fonts`): the worker keeps each one the first time it is fetched.
 * 4. Writes `precache.json` (for people and tests) and puts both lists at the top of `offline.worker.js`.
 *
 * Why the list lives inside the worker file: a browser checks the worker script for changes on every navigation and
 * installs a new worker only when the bytes differ. The list carries a version made from the bytes of every listed
 * file, so any change to any file of the release changes the worker, and the new worker installs the new files in the
 * background. Nothing has to poll for updates.
 *
 * One file, one entry: when the build keeps a font under its content-hashed name *and* its plain name (fingerprint.ts copies
 * the page's fonts, because the font registry and the font probes address them by the plain name), only the hashed copy
 * is listed. That is the name the page's style sheet fetches, so it is the one the offline page asks for. Listing both
 * kept the same bytes twice (#830: the 223,748-byte Nerd Font symbols, 393,112 B in all for four fonts), and a plain
 * twin whose bytes differ from its hashed name fails the build, because the page would load one font and the rest
 * of the app another.
 *
 * Fonts (#1005): the shell keeps the page's fonts (the declared page font, Geist, the Nerd symbols, the Docs copy), the
 * default terminal font, and every licence text. Every other terminal family is kept by the worker on first use instead
 * ({@link inOfflineShell} in `packages/ui/src/fonts.ts` is the rule, read by the page too). Keeping all 26 families cost
 * 1.7 MB of every device's first download for fonts most people never pick, and the release build, which adds the
 * Secrets module, went 64,702 B over the budget with them. Those files are hashed into the version too, so a changed
 * font installs a new worker, which revalidates the copies on the device. A font a person never used while online draws
 * with its fallback offline (`loadFont`); the licence texts stay because THIRD_PARTY_NOTICES.md names them.
 *
 * Never listed: the compressed copies (`.br`, `.gz`, which the server picks by itself), the build's own bookkeeping
 * (`chunks.json`, `precache.json`), the worker itself, and the roster signer WebAssembly ({@link SIGNER_WASM}). The
 * signer is used once per deployment, by the page that makes the owner's account, to sign the roster genesis
 * (#801 U5); every device keeping it offline would download it for nothing, and that page is online by definition. Account data never comes from a file, so nothing here can
 * hold any (`/auth`, `/v1` and `/remote` are requests, not files in `dist/`).
 */
import { createHash } from "node:crypto";
import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { FINGERPRINTED_NAME, plainName } from "./fingerprint";
import { FONTS, inOfflineShell, type MonoFont } from "../../packages/ui/src/fonts";

/** The largest the offline shell may be, in bytes of the files as built (not compressed): 8 MiB. Fonts kept on first use do not count. */
export const SHELL_BUDGET_BYTES = 8 * 1024 * 1024;

/** The worker's file name in `dist/`; the page registers it by this fixed name. */
export const WORKER_FILE = "offline.worker.js";

/** The global the worker reads its list from; the build writes `self.<name>=<list>;` as the worker's first statement. */
export const PRECACHE_GLOBAL = "__infraternalPrecache";

/** What the build hands the worker: one version for the whole release, the URL paths to keep, and the fonts to keep on first use. */
export interface Precache {
  /** 16 hex digits of a SHA-256 over every listed path and its bytes, `fonts` included; it names the worker's cache. */
  version: string;
  /** Root-relative URL paths, sorted, `/` for the page. */
  paths: string[];
  /** Root-relative URL paths of the terminal font files the worker keeps the first time they are fetched, sorted. */
  fonts: string[];
}

/** A listed file and its size, for the budget and the report. */
export interface PrecacheEntry {
  /** The URL path the worker fetches and keeps (`/` for `index.html`). */
  path: string;
  /** Size of the file as built, in bytes. */
  bytes: number;
}

/** The list with its sizes; {@link writePrecache} returns it so the build can print the total. */
export interface PrecacheReport extends Precache {
  /** Every listed file with its size. */
  entries: PrecacheEntry[];
  /** Sum of the sizes. */
  totalBytes: number;
  /** Sum of the sizes of the `fonts` files, outside the budget. */
  fontBytes: number;
}

/**
 * The `dist`-relative face files of every registered font the shell leaves out ({@link inOfflineShell} false).
 * @param registry the font registry (the real one unless a test passes its own)
 */
export function runtimeFontFiles(registry: readonly MonoFont[] = FONTS): Set<string> {
  return new Set(registry.filter((font) => !inOfflineShell(font)).flatMap((font) => font.faces.map((face) => `fonts/${face.file}`)));
}

/**
 * The roster signer WebAssembly as the build names it, plain or content-hashed (`infraternal_browser_signer_bg.wasm`,
 * `infraternal_browser_signer_bg-<hash>.wasm`), in any folder. Left out of the shell (module docs).
 */
export const SIGNER_WASM = /(?:^|\/)infraternal_browser_signer_bg(?:-[0-9a-z]+)?\.wasm$/;

/** Files under `dist/` that are never part of the shell: compressed copies, build bookkeeping, the worker itself, and the signer. */
function excluded(relativePath: string): boolean {
  return /\.(?:br|gz)$/.test(relativePath) || relativePath === "chunks.json" || relativePath === "precache.json" ||
    relativePath === WORKER_FILE || SIGNER_WASM.test(relativePath);
}

/** Every file under `dir`, as `/`-separated paths relative to `root`. */
async function filesUnder(root: string, dir: string): Promise<string[]> {
  const found: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...await filesUnder(root, path));
    else if (entry.isFile()) found.push(relative(root, path).split(sep).join("/"));
  }
  return found;
}

/**
 * Leaves out every plain-named file whose content-hashed copy is also in `files`, so each font is kept once.
 * @param files paths relative to `dist`
 * @param read reads one of them
 * @returns the files to list
 * @throws when a plain twin's bytes differ from its hashed copy's: the build renamed one file and changed the other
 */
async function withoutPlainTwins(files: readonly string[], read: (file: string) => Promise<Uint8Array>): Promise<string[]> {
  const listed = new Set(files);
  const twins = new Set<string>();
  for (const file of files) {
    if (!FINGERPRINTED_NAME.test(file)) continue;
    const plain = plainName(file);
    if (plain === file || !listed.has(plain)) continue;
    if (!Buffer.from(await read(file)).equals(Buffer.from(await read(plain)))) throw new Error(`precache: ${plain} and its hashed copy ${file} differ`);
    twins.add(plain);
  }
  return files.filter((file) => !twins.has(file));
}

/** The URL path the browser asks for to get `relativePath`: `index.html` at the top is the page at `/`. */
export function urlPath(relativePath: string): string {
  return relativePath === "index.html" ? "/" : `/${relativePath}`;
}

/**
 * Builds the list for the finished bundle in `dist`, without writing anything.
 * @throws when the shell is larger than `budget` bytes, naming the largest files so the cause is plain.
 */
export async function precacheFor(dist: string, budget = SHELL_BUDGET_BYTES, registry: readonly MonoFont[] = FONTS): Promise<PrecacheReport> {
  const read = (file: string): Promise<Uint8Array> => readFile(join(dist, file));
  const all = await withoutPlainTwins((await filesUnder(dist, dist)).filter((path) => !excluded(path)).sort(), read);
  const onFirstUse = runtimeFontFiles(registry);
  const files = all.filter((file) => !onFirstUse.has(file));
  const fontFiles = all.filter((file) => onFirstUse.has(file));
  if (!files.includes("index.html")) throw new Error(`precache: ${dist} has no index.html`);
  const digest = createHash("sha256");
  const entries: PrecacheEntry[] = [];
  for (const file of files) {
    const bytes = await read(file);
    const path = urlPath(file);
    digest.update(path).update("\0").update(bytes).update("\0");
    entries.push({ path, bytes: bytes.byteLength });
  }
  // Marked apart from the shell, so moving a file between the lists changes the version too.
  let fontBytes = 0;
  for (const file of fontFiles) {
    const bytes = await read(file);
    digest.update("font\0").update(urlPath(file)).update("\0").update(bytes).update("\0");
    fontBytes += bytes.byteLength;
  }
  const totalBytes = entries.reduce((sum, entry) => sum + entry.bytes, 0);
  if (totalBytes > budget) {
    const largest = [...entries].sort((a, b) => b.bytes - a.bytes).slice(0, 5).map((entry) => `${entry.path} ${entry.bytes} B`).join(", ");
    throw new Error(`precache: the offline shell is ${totalBytes} B, over its ${budget} B budget (largest: ${largest})`);
  }
  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { version: digest.digest("hex").slice(0, 16), paths: entries.map((entry) => entry.path), fonts: fontFiles.map(urlPath), entries, totalBytes, fontBytes };
}

/**
 * Writes `precache.json` and puts the list at the top of the worker in `dist`. Run it after every other file of the
 * bundle is final and before the compressed copies are made, so the copies of the worker carry the list too.
 */
export async function writePrecache(dist: string, budget = SHELL_BUDGET_BYTES): Promise<PrecacheReport> {
  const report = await precacheFor(dist, budget);
  const list: Precache = { version: report.version, paths: report.paths, fonts: report.fonts };
  await writeFile(join(dist, "precache.json"), JSON.stringify({ ...list, totalBytes: report.totalBytes, fontBytes: report.fontBytes }, null, 1));
  const workerPath = join(dist, WORKER_FILE);
  await stat(workerPath);
  const worker = await readFile(workerPath, "utf8");
  await writeFile(workerPath, `self.${PRECACHE_GLOBAL}=${JSON.stringify(list)};\n${worker}`);
  return report;
}
