/** The offline shell list (precache.ts, #769 F1): what it lists, what it leaves out, its budget, and its version. */
import { afterEach, expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PRECACHE_GLOBAL, precacheFor, runtimeFontFiles, writePrecache } from "./precache";
import { DEFAULT_TERMINAL_FONT_ID, FONTS, fontById, inOfflineShell } from "../../packages/ui/src/fonts";

/** Temporary bundles made by a test, removed after it. */
const made: string[] = [];
afterEach(async () => { for (const dir of made.splice(0)) await rm(dir, { recursive: true, force: true }); });

/** Writes a small fake bundle: the page, a chunk, a font, a docs page, compressed copies, bookkeeping and the worker. */
async function bundle(): Promise<string> {
  const dist = await mkdtemp(join(tmpdir(), "precache-"));
  made.push(dist);
  await mkdir(join(dist, "fonts"), { recursive: true });
  await mkdir(join(dist, "docs", "start"), { recursive: true });
  await writeFile(join(dist, "index.html"), "<!doctype html>");
  await writeFile(join(dist, "main.0123456789.js"), "console.log(1)");
  await writeFile(join(dist, "main.0123456789.js.br"), "x");
  await writeFile(join(dist, "main.0123456789.js.gz"), "x");
  await writeFile(join(dist, "fonts", "a.woff2"), "font");
  await writeFile(join(dist, "docs", "start", "index.html"), "<p>docs</p>");
  await writeFile(join(dist, "chunks.json"), "{}");
  await writeFile(join(dist, "offline.worker.js"), "/* worker */");
  return dist;
}

test("lists every shell file, keeps the page under /, and leaves out copies, bookkeeping and the worker", async () => {
  const report = await precacheFor(await bundle());
  expect(report.paths).toEqual(["/", "/docs/start/index.html", "/fonts/a.woff2", "/main.0123456789.js"]);
  expect(report.totalBytes).toBe("<!doctype html>".length + "<p>docs</p>".length + "font".length + "console.log(1)".length);
  expect(report.version).toMatch(/^[0-9a-f]{16}$/);
});

test("the roster signer WebAssembly is never kept offline, under any of its build names", async () => {
  const dist = await bundle();
  const before = await precacheFor(dist);
  await writeFile(join(dist, "infraternal_browser_signer_bg-4swqeqke.wasm"), new Uint8Array(4096));
  await writeFile(join(dist, "infraternal_browser_signer_bg.wasm"), new Uint8Array(4096));
  await mkdir(join(dist, "wasm"), { recursive: true });
  await writeFile(join(dist, "wasm", "infraternal_browser_signer_bg-0a1b2c3d.wasm"), new Uint8Array(4096));
  // The mesh peer's module stays listed: only the signer is left out.
  await writeFile(join(dist, "infraternal_browser_peer_bg-4swqeqke.wasm"), new Uint8Array(8));
  const after = await precacheFor(dist);
  expect(after.paths).toEqual([...before.paths, "/infraternal_browser_peer_bg-4swqeqke.wasm"].sort());
  expect(after.totalBytes).toBe(before.totalBytes + 8);
});

test("the version changes when any listed file's bytes change, and only then", async () => {
  const dist = await bundle();
  const first = (await precacheFor(dist)).version;
  await writeFile(join(dist, "main.0123456789.js.br"), "other copy");
  expect((await precacheFor(dist)).version).toBe(first);
  await writeFile(join(dist, "fonts", "a.woff2"), "font2");
  expect((await precacheFor(dist)).version).not.toBe(first);
});

test("a shell over its budget fails the build and names the largest file", async () => {
  const dist = await bundle();
  await writeFile(join(dist, "big.wasm"), new Uint8Array(2048));
  await expect(precacheFor(dist, 1024)).rejects.toThrow(/over its 1024 B budget \(largest: \/big\.wasm 2048 B/);
});

test("writing the list puts it first in the worker and in precache.json", async () => {
  const dist = await bundle();
  const report = await writePrecache(dist);
  const worker = await readFile(join(dist, "offline.worker.js"), "utf8");
  expect(worker).toBe(`self.${PRECACHE_GLOBAL}=${JSON.stringify({ version: report.version, paths: report.paths, fonts: report.fonts })};\n/* worker */`);
  const json = JSON.parse(await readFile(join(dist, "precache.json"), "utf8")) as { paths: string[]; totalBytes: number };
  expect(json.paths).toEqual(report.paths);
  expect(json.totalBytes).toBe(report.totalBytes);
  // A second build step that lists again must not list its own output.
  expect((await precacheFor(dist)).paths).toEqual(report.paths);
});

test("a font kept under its hashed and its plain name is listed once, under the hashed name the page fetches", async () => {
  const dist = await bundle();
  await writeFile(join(dist, "fonts", "a.0123456789.woff2"), "font");
  const report = await precacheFor(dist);
  expect(report.paths).toEqual(["/", "/docs/start/index.html", "/fonts/a.0123456789.woff2", "/main.0123456789.js"]);
  expect(report.totalBytes).toBe("<!doctype html>".length + "<p>docs</p>".length + "font".length + "console.log(1)".length);
});

test("no file is listed twice under two names, and a plain twin that differs from its hashed copy fails the build", async () => {
  const dist = await bundle();
  await mkdir(join(dist, "fonts", "b"), { recursive: true });
  await writeFile(join(dist, "fonts", "b", "roman.latin.woff2"), "face");
  await writeFile(join(dist, "fonts", "b", "roman.latin.abcdef0123.woff2"), "face");
  const { paths } = await precacheFor(dist);
  const plain = paths.map((path) => path.replace(/\.[0-9a-f]{10}(\.[a-z0-9]+)$/, "$1"));
  expect(new Set(plain).size).toBe(paths.length);
  await writeFile(join(dist, "fonts", "b", "roman.latin.woff2"), "other face");
  await expect(precacheFor(dist)).rejects.toThrow("precache: fonts/b/roman.latin.woff2 and its hashed copy fonts/b/roman.latin.abcdef0123.woff2 differ");
});

/**
 * Adds every face file of the real font registry, each family's licence text, and the page's hashed font copies, the
 * way the build lays them out, so the split below is checked against the fonts that actually ship (#1005).
 */
async function withRegistryFonts(dist: string): Promise<void> {
  for (const font of FONTS) {
    await mkdir(join(dist, "fonts", font.id), { recursive: true });
    await writeFile(join(dist, "fonts", font.id, "OFL.txt"), `licence ${font.id}`);
    for (const face of font.faces) await writeFile(join(dist, "fonts", face.file), `face ${face.file}`);
  }
  // The page's own faces are kept under a hashed name too (fingerprint.ts); only that copy is listed.
  for (const face of fontById("maple-mono-nf")!.faces) await writeFile(join(dist, "fonts", face.file.replace(/\.woff2$/, ".0123456789.woff2")), `face ${face.file}`);
  await writeFile(join(dist, "fonts", "nerd-symbols.abcdef0123.woff2"), "symbols");
  await writeFile(join(dist, "fonts", "Geist-Variable.abcdef0123.woff2"), "geist");
}

test("the shell keeps only the page fonts, the default terminal font and the licences; every other family is kept on first use", async () => {
  const dist = await bundle();
  await withRegistryFonts(dist);
  const report = await precacheFor(dist);
  const shellFaces = report.paths.filter((path) => path.startsWith("/fonts/") && path.endsWith(".woff2"));
  expect(shellFaces).toEqual([
    "/fonts/Geist-Variable.abcdef0123.woff2",
    "/fonts/a.woff2",
    ...fontById(DEFAULT_TERMINAL_FONT_ID)!.faces.map((face) => `/fonts/${face.file}`).sort(),
    "/fonts/maple-mono-nf/italic.latin.0123456789.woff2",
    "/fonts/maple-mono-nf/roman.latin.0123456789.woff2",
    "/fonts/nerd-symbols.abcdef0123.woff2",
  ]);
  const others = FONTS.filter((font) => !inOfflineShell(font));
  expect(others.length).toBe(FONTS.length - 2);
  expect(report.fonts).toEqual(others.flatMap((font) => font.faces.map((face) => `/fonts/${face.file}`)).sort());
  expect(report.fonts.some((path) => report.paths.includes(path))).toBe(false);
  // Every family's licence text stays in the shell, the families kept on first use included.
  for (const font of FONTS) expect(report.paths).toContain(`/fonts/${font.id}/OFL.txt`);
  expect(report.fontBytes).toBe(report.fonts.reduce((sum, path) => sum + `face ${path.slice("/fonts/".length)}`.length, 0));
});

test("fonts kept on first use do not count against the budget, and a change to one changes the version", async () => {
  const dist = await bundle();
  await withRegistryFonts(dist);
  const [file] = runtimeFontFiles();
  await writeFile(join(dist, file!), new Uint8Array(4096));
  const before = await precacheFor(dist, 2048);
  expect(before.totalBytes).toBeLessThan(2048);
  expect(before.fontBytes).toBeGreaterThan(4096);
  await writeFile(join(dist, file!), new Uint8Array(4097));
  expect((await precacheFor(dist, 2048)).version).not.toBe(before.version);
});

test("writing the list hands the worker the fonts to keep on first use", async () => {
  const dist = await bundle();
  await withRegistryFonts(dist);
  const report = await writePrecache(dist);
  const worker = await readFile(join(dist, "offline.worker.js"), "utf8");
  const list = JSON.parse(worker.slice(`self.${PRECACHE_GLOBAL}=`.length, worker.indexOf(";\n"))) as { fonts: string[] };
  expect(list.fonts).toEqual(report.fonts);
  expect(list.fonts.length).toBeGreaterThan(0);
});
