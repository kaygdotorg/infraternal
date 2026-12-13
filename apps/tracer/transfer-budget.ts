/**
 * Gates the production JavaScript transfer in two budgets (D188), and the font transfer (D175).
 *
 * - **Critical path**: everything needed before the first paint of sign-in and of the first screen (the entries,
 *   their static imports, the core screen, the terminal and its renderer with the WASM). Strict, and unchanged.
 * - **On demand**: code that loads only when the person takes an action (the add-host wizard, the share studio,
 *   a Settings window): modules named `*.on-demand.ts` and what only they reach. Its own budget.
 * - **Deferred**: code that loads after the first screen is up (the canvas: views, Mesh, the toolbar's
 *   edit mode, the settings windows). Its own budget: the size at the time of the decision plus a stated margin.
 *
 * Which chunk is which comes from the build graph (`chunks.json`, written by build.ts from the bundler's own
 * metafile), never from a list of chunk names. A chunk the graph did not classify fails the gate.
 *
 * WebAssembly is outside the JavaScript classes and has a budget per file (`wasm-budget.ts`, #882): every shipped
 * `.wasm` must have one, and each states who loads it.
 */
import { readdir, readFile, stat } from "node:fs/promises";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { SEARCH_LOADER_PATH, SEARCH_WASM_PATH } from "./src/search-wire";
import { FINGERPRINTED_NAME } from "./fingerprint";
import { SECRETS_LOADER_PATH } from "./secrets-assets";
import { checkWasm, checkWasmFloors } from "./wasm-budget";

/** The build output folder to measure; `TRACER_DIST`, default `dist`. */
const dist = process.env.TRACER_DIST ?? "dist";
/** Bytes in a kibibyte. */
const KIB = 1024;
/** The compressed size limits per class: critical and deferred for the whole class, on-demand for each chunk. */
const limits = {
  critical: { gzip: 320 * KIB, brotli: 267 * KIB },
  // Release-6 shared layout and offline drawing measured 56,712 B gzip / 50,322 B brotli. D188 defines this class and
  // its separate budget; the number is set here, to the measured size rounded up to a whole KiB plus a 4 KiB margin:
  // 60 KiB gzip / 54 KiB brotli.
  deferred: { gzip: 60 * KIB, brotli: 54 * KIB },
  // On demand (D188 names the class; the numbers are set here): the limit is per chunk, not for the class. A module named `*.on-demand.ts` costs nothing until the
  // person asks for it (the Mesh view, the session manager, a Settings window, the add-host wizard), so adding another
  // such feature must not take budget from the others; what the gate guards is that no single one grows without
  // thought. 22 KiB gzip / 19 KiB brotli each. The limit was 20 / 18 KiB until the canvas was removed (#691): the
  // bundler then merged more shared code into one chunk, 20,820 B gzip / 18,377 B brotli, against 19,356 / 17,077 B
  // before. That chunk loads only when a person opens its feature, so the first screen is unaffected. The class total
  // is reported, not limited.
  onDemand: { gzip: 22 * KIB, brotli: 19 * KIB },
};
/**
 * The WebAssembly files, each against its own budget (wasm-budget.ts, #882). The terminal engine's wasm is a file of
 * its own (#573): its budget row only matches the content-hashed name the server caches for good, so a plain name
 * fails as unbudgeted. The base64 copy it replaced cost 133 KB of the terminal chunk's Brotli against 99 KB for the
 * raw wasm.
 */
const wasm = await checkWasm(dist);
for (const line of wasm.lines) console.log(line);
if (wasm.failures.length > 0) throw new Error(wasm.failures.join("; "));
/** Modules that must not ship as placeholders (wasm-budget.ts `WASM_FLOORS`, #801 U5): the roster signer. */
const floors = await checkWasmFloors(dist);
for (const line of floors.lines) console.log(line);
if (floors.failures.length > 0) throw new Error(floors.failures.join("; "));
/** Search WASM encodings are all required in the production distribution (the budget alone would accept identity). */
const searchWasm = `${dist}/${SEARCH_WASM_PATH}`;
await Promise.all([`${searchWasm}.gz`, `${searchWasm}.br`].map((path) => stat(path)));
/** The chunk lists the build wrote to `chunks.json`. */
const classes = JSON.parse(await readFile(`${dist}/chunks.json`, "utf8")) as { critical: string[]; deferred: string[]; onDemand: string[] };
/** The compressed size of each on-demand chunk, checked one by one. */
const onDemandChunks = new Map<string, { gzip: number; brotli: number }>();
/** Running totals per class: size as written, gzip and Brotli. */
const totals = { critical: { identity: 0, gzip: 0, brotli: 0 }, deferred: { identity: 0, gzip: 0, brotli: 0 }, onDemand: { identity: 0, gzip: 0, brotli: 0 } };
for (const name of await readdir(dist, { recursive: true })) {
  // The docs pages' own script (docs/doc.js, docs-build.ts) is a file of its own, loaded only by a standalone docs page: it is not
  // part of the app's bundle and has no chunk class. (The canvas reader runs the same code from an on-demand chunk, which is counted.)
  if (!name.endsWith(".js") || name.startsWith("docs/")) continue;
  const klass = classes.critical.includes(name) ? "critical" : classes.deferred.includes(name) ? "deferred" : classes.onDemand.includes(name) ? "onDemand" : undefined;
  if (!klass) throw new Error(`${name} is in no chunk class: chunks.json is stale, rebuild`);
  // The server gives a year-long immutable cache only to `chunk-<8 alphanumerics>.js` and to names with a fingerprint
  // (web_assets.rs). Every split chunk must have a content-hashed name, or a returning visit would revalidate (or miss) it. The
  // app's entry carries a fingerprint too (fingerprint.ts); the workers are named for their role (code loads them by that name)
  // and revalidate with a conditional request.
  const entry = /^main\.[0-9a-f]{10}\.js$/.test(name) || name.endsWith(".worker.js") || name.endsWith(".worker.on-demand.js")
    || name === SEARCH_LOADER_PATH // The generated worker binding revalidates under its known name.
    || SECRETS_LOADER_PATH.test(name); // The vault module's loader carries a content hash of its own (secrets-assets.ts).
  if (!entry && !/^chunk-[0-9a-z]{8}\.js$/.test(name)) throw new Error(`${name} has no content-hashed chunk name`);
  const identity = (await stat(`${dist}/${name}`)).size;
  const gzip = await stat(`${dist}/${name}.gz`).then((file) => file.size).catch(() => identity);
  const brotli = await stat(`${dist}/${name}.br`).then((file) => file.size).catch(() => identity);
  if (klass === "onDemand") onDemandChunks.set(name, { gzip, brotli });
  totals[klass].identity += identity;
  totals[klass].gzip += gzip;
  totals[klass].brotli += brotli;
  console.log(`${klass} ${name}: identity=${identity} gzip=${gzip} brotli=${brotli} bytes`);
}
if (totals.critical.identity === 0) throw new Error("no production JavaScript found");
for (const klass of ["critical", "deferred", "onDemand"] as const) {
  const t = totals[klass], l = limits[klass];
  console.log(`JavaScript transfer, ${klass}: identity=${t.identity} gzip=${t.gzip}/${l.gzip} brotli=${t.brotli}/${l.brotli} bytes`);
}
if (totals.critical.gzip > limits.critical.gzip || totals.critical.brotli > limits.critical.brotli) {
  throw new Error("production critical-path JavaScript exceeds the compressed transfer budget");
}
/** The largest on-demand chunk by gzip size, reported in the log. */
const biggest = { name: "", gzip: 0, brotli: 0 };
for (const [name, size] of onDemandChunks) if (size.gzip > biggest.gzip) Object.assign(biggest, { name, ...size });
console.log(`JavaScript transfer, onDemand largest chunk ${biggest.name}: gzip=${biggest.gzip}/${limits.onDemand.gzip} brotli=${biggest.brotli}/${limits.onDemand.brotli} bytes (class total gzip=${totals.onDemand.gzip} brotli=${totals.onDemand.brotli}, not limited)`);
for (const [name, size] of onDemandChunks) {
  if (size.gzip > limits.onDemand.gzip || size.brotli > limits.onDemand.brotli) throw new Error(`on-demand chunk ${name} exceeds its compressed transfer budget`);
}
if (totals.deferred.gzip > limits.deferred.gzip || totals.deferred.brotli > limits.deferred.brotli) {
  throw new Error("production deferred JavaScript exceeds its compressed transfer budget");
}

/**
 * Gates the self-hosted font transfer (D87, D175). Fonts are woff2, which is already
 * compressed, so the figures are wire sizes with gzip and brotli measured as a check that no
 * encoding would add or save bytes. Every directory under dist/fonts is one family and must
 * have a budget below; a family nobody budgeted fails the build. Limits per family:
 *  - critical: the upright face of the default family is preloaded and gates the sign-in card
 *    and the first terminal paint, so it must stay small (one variable face replaced the
 *    regular, medium and semibold statics that the sign-in card pulled in, 101 KB, and the
 *    Geist Mono file before them, 71 KB);
 *  - total: every face of the family, upright and italic. Other families are fetched only when
 *    previewed or picked, so their size is paid on first use, never on first paint.
 * Nerd Font symbols are budgeted apart: they are fetched only when output holds a prompt icon.
 */
/** Bytes in a kibibyte, for the font budgets. */
const KB = 1024;
/** Font budgets by family folder: `critical` for the preloaded upright face, `total` for all faces. */
const familyBudgets: Record<string, { critical?: number; total: number }> = {
  "maple-mono-nf": { critical: 50 * KB, total: 104 * KB },
  // Sizes measured at subset time (identity bytes): roman + italic, rounded up to the next KB
  // plus a small allowance. Commit Mono has four static faces, so its total covers all four.
  "geist-mono": { total: 44 * KB },
  "jetbrains-mono": { total: 74 * KB },
  "commit-mono": { total: 74 * KB },
  // Monaspace totals grew 13-14 KB per family when the ss01-ss10 ligature sets were promoted into calt (#691, J1854); a family loads only when chosen.
  "monaspace-neon": { total: 100 * KB },
  "ibm-plex-mono": { total: 44 * KB },
  "cascadia-code": { total: 86 * KB },
  "fira-code": { total: 40 * KB },
  "source-code-pro": { total: 48 * KB },
  // D329 (#323), measured the same way (identity bytes of every face, rounded up to the next KB plus about 4 KB). None is fetched until chosen.
  "iosevka": { total: 108 * KB },
  "victor-mono": { total: 105 * KB },
  // One unchanged 22,496-byte face, loaded only with the selected number font.
  "departure-mono": { total: 24 * KB },
  // OpenMono has four static faces. The approved subset totals 100,276 bytes.
  "openmono": { total: 102 * KB },
  "recursive-mono": { total: 76 * KB },
  "martian-mono": { total: 24 * KB },
  "intel-one-mono": { total: 48 * KB },
  "fantasque-sans-mono": { total: 102 * KB },
  "hack": { total: 98 * KB },
  "inconsolata": { total: 26 * KB },
  "0xproto": { total: 50 * KB },
  "lilex": { total: 70 * KB },
  // 25 KB: ss01 (the ligature set) moved into calt in the subset, +4.6 KB (#691).
  "paper-mono": { total: 25 * KB },
  "monaspace-argon": { total: 104 * KB },
  "monaspace-xenon": { total: 107 * KB },
  "monaspace-radon": { total: 152 * KB },
  "monaspace-krypton": { total: 87 * KB },
};
/** The size limit for the Nerd Font symbols file. */
const symbolsLimit = 230 * KB;
/** The folder holding the font families in the build output. */
const fontRoot = `${dist}/fonts`;
const fontEntries = await readdir(fontRoot, { withFileTypes: true });
let fontFailure = "";
const summary: string[] = [];
const sized = async (path: string): Promise<number> => {
  const bytes = await readFile(path);
  const gzip = Math.min(bytes.length, gzipSync(bytes, { level: 9 }).length);
  const brotli = Math.min(bytes.length, brotliCompressSync(bytes).length);
  console.log(`${path.replace(`${dist}/`, "")}: identity=${bytes.length} gzip=${gzip} brotli=${brotli} bytes`);
  return bytes.length;
};
for (const entry of fontEntries) {
  // A fingerprinted font is a copy of a plain-named one (fingerprint.ts); counting both would double the family.
  if (FINGERPRINTED_NAME.test(entry.name)) continue;
  if (!entry.isDirectory()) {
    if (entry.name === "nerd-symbols.woff2") {
      const size = await sized(`${fontRoot}/${entry.name}`);
      summary.push(`symbols=${size}/${symbolsLimit}`);
      if (size > symbolsLimit) fontFailure ||= "the Nerd Font symbols exceed the transfer budget";
    }
    continue;
  }
  const budget = familyBudgets[entry.name];
  if (!budget) { fontFailure ||= `font family ${entry.name} has no transfer budget`; continue; }
  let total = 0;
  let critical = 0;
  for (const name of (await readdir(`${fontRoot}/${entry.name}`)).filter((file) => file.endsWith(".woff2") && !FINGERPRINTED_NAME.test(file)).sort()) {
    const size = await sized(`${fontRoot}/${entry.name}/${name}`);
    total += size;
    if (name === "roman.latin.woff2") critical = size;
  }
  summary.push(`${entry.name}=${total}/${budget.total}${budget.critical ? ` (critical ${critical}/${budget.critical})` : ""}`);
  if (total === 0 || total > budget.total) fontFailure ||= `font family ${entry.name} exceeds its transfer budget`;
  if (budget.critical && (critical === 0 || critical > budget.critical)) fontFailure ||= `the upright face of ${entry.name} exceeds its critical budget`;
}
console.log(`Font transfer: ${summary.join(" ")} bytes`);
if (fontFailure) throw new Error(fontFailure);
for (const name of Object.keys(familyBudgets)) {
  if (!fontEntries.some((entry) => entry.isDirectory() && entry.name === name)) throw new Error(`font family ${name} has a budget but no files in dist/fonts`);
}
