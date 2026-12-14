/** Bundles the tracer and workers, copies licensed fonts, and writes static compressed encodings. */
import { cp, mkdir, rm } from "node:fs/promises";
import { verifySearchWorker } from "./check-search-assets";
import { SEARCH_LOADER_PATH } from "./src/search-wire";
import { precompress } from "./precompress";
import { pngToIco } from "./favicon-ico";
import { browserFileLoader } from "./browser-build";
import { classifyChunks, type MetaOutput } from "./chunk-classes";
import { returningVisitChunks, staticClosure, withModulePreload, withReturningVisitPreload } from "./entry-preload";
import { buildDocs } from "./docs-build";
import type { BunPlugin, PluginBuilder } from "bun";
import { docsDatasetPlugin } from "./docs-dataset";
import { fingerprintAssets, withHashedReferences } from "./fingerprint";
import { writePrecache } from "./precache";
import { placeSecretsModule } from "./secrets-assets";

// TRACER_DIST builds elsewhere (a build next to a running preview server must not replace its files).
const dist = process.env.TRACER_DIST ?? "dist";

await rm(dist, { recursive: true, force: true });
await mkdir(`${dist}/fonts`, { recursive: true });
const recoveryUiMode = process.env.INFRATERNAL_RECOVERY_UI ?? "off";
if (!["off", "preview", "1"].includes(recoveryUiMode)) {
  throw new Error("INFRATERNAL_RECOVERY_UI must be off, preview, or 1");
}
// The clusters concept mockup (#89) is preview-only (D162): the production bundle leaves it out
// unless the build asks for it, so it never counts against the transfer budget or ships.
const clustersPreview = process.env.INFRATERNAL_CLUSTERS_PREVIEW === "1";
// The docs' figures (#302) are captured from this preview build with the mock world's names replaced by plain ones
// (docs-dataset.ts). The transform only exists in a build that asks for it; the product never has it.
const docsDataset = process.env.TRACER_DATASET === "docs";
if (docsDataset && !clustersPreview) throw new Error("TRACER_DATASET=docs needs INFRATERNAL_CLUSTERS_PREVIEW=1: the mock world is only in the preview build");
// The commit the bundle was built from, shown (and copied) from Settings, About. A tree
// without git history reports nothing, and the UI then says "dev". Reproducible
// package builds supply the source revision and timestamp explicitly.
const commit = process.env.INFRATERNAL_BUILD_COMMIT ?? Bun.spawnSync(["git", "rev-parse", "HEAD"], { stderr: "ignore" }).stdout.toString().trim();
/**
 * The signed release this bundle ships in (`scripts/release/build` exports it), so the app can name its own release
 * channel, for example in the Add hosts link to the web install wizard (#799). Builds outside a release leave it empty.
 */
const releaseVersion = process.env.INFRATERNAL_RELEASE_VERSION ?? "";
/**
 * The Secrets vault module (#830), prebuilt by scripts/build-secrets-wasm, so this build never needs cargo (secrets-assets.ts).
 * Without a folder the app has no Secrets section; with one, the page learns the two hashed paths and the full SHA-256 of each
 * through a define below, and runs neither file unless the fetched bytes match (#830, P1-5).
 */
const secretsModule = await placeSecretsModule(process.env.TRACER_SECRETS_WASM_DIR || undefined, dist);
/**
 * The bundler plugins for this build: the docs' dataset transform when the docs ask for it, the browser file loader, and
 * in a production build the plugin that turns every preview-only module (the mockups, the layout review double and the
 * test double's private terminal path) into an empty module, so none of them ships.
 */
const plugins: BunPlugin[] = [...(docsDataset ? [docsDatasetPlugin] : []), ...(clustersPreview ? [browserFileLoader] : [browserFileLoader, {
    // Without the preview flag the mockups resolve to empty modules (their calls are unreachable: the define is false).
    // The test double's private terminal path is one of them (src/mock-private-path.preview.ts, imported as
    // `./mock-private-path.preview` from src/ and `../../mock-private-path.preview` from src/canvas/sessions/live.ts);
    // mock-path-gate.ts checks it. So is the updates double (src/canvas/updates/double.preview.ts, imported as
    // `../updates/double.preview` from src/canvas/settings-rows/product-source.ts, #935).
    name: "leave-out-mockups",
    setup(builder: PluginBuilder) {
      builder.onResolve({ filter: /^(\.\/(canvas\/mock(\/windows-proto\/canvas)?|canvas\/model\/layout-review-double|add-host-prototype|perf-hud\.on-demand|mock-private-path\.preview)|\.\.\/\.\.\/mock-private-path\.preview|\.\.\/updates\/double\.preview)$/ }, (args) => ({ path: args.path, namespace: "left-out" }));
      builder.onLoad({ filter: /.*/, namespace: "left-out" }, () => ({ contents: "export const mountMockup = undefined; export const mountAddHostPrototype = undefined; export const mountCanvas = undefined; export const mountPerfHud = undefined; export const createLayoutReviewDouble = undefined; export const previewPrivatePath = undefined; export const previewOwnDevice = undefined; export const previewUpdatesSource = undefined;", loader: "js" }));
    },
  }])];
/** Emit the page and independent worker entries for the browser. */
const build = await Bun.build({
  // The app-window decode worker is an on-demand entry: its file name ends in `.on-demand.ts`, so the transfer gate counts it
  // with the other on-demand code and not with the first screen (chunk-classes.ts).
  entrypoints: ["src/main.ts", "src/offline.worker.ts", "src/search.worker.on-demand.ts", "../../packages/ui/src/backdrop.worker.ts", "../../packages/ui/src/faulty-terminal.worker.ts", "src/canvas/appwin/decode.worker.on-demand.ts"],
  outdir: dist,
  naming: { entry: "[name].js" },
  // TRACER_NO_MINIFY=1 or TRACER_BUILD_READABLE=1 keeps function names, so a CPU profile can be read.
  minify: process.env.TRACER_NO_MINIFY === undefined && process.env.TRACER_BUILD_READABLE !== "1",
  target: "browser",
  splitting: true, // the terminal chunk loads after sign-in (see src/main.ts)
  define: { __CLUSTERS_PREVIEW__: JSON.stringify(clustersPreview), __RECOVERY_UI_MODE__: JSON.stringify(recoveryUiMode), __BUILD_DATE__: JSON.stringify(process.env.INFRATERNAL_BUILD_DATE ?? new Date().toISOString()), __BUILD_COMMIT__: JSON.stringify(/^[0-9a-f]{40}$/.test(commit) ? commit : ""), __RELEASE_VERSION__: JSON.stringify(releaseVersion), __SECRETS_MODULE__: JSON.stringify(secretsModule) },
  metafile: true,
  plugins,
});
if (!build.success) {
  throw new Error(build.logs.map((log) => log.message).join("\n"));
}
await Promise.all([
  // The page is written below, once the build graph says which chunks the entry needs at once.
  cp("style.css", `${dist}/style.css`),
  cp("auth.css", `${dist}/auth.css`),
  cp("canvas.css", `${dist}/canvas.css`),
  cp("shell.css", `${dist}/shell.css`),
  cp("shell-tokens.css", `${dist}/shell-tokens.css`),
  cp("shell-workspaces.css", `${dist}/shell-workspaces.css`),
  cp("../../packages/ui/shell.css", `${dist}/ui-shell.css`),
  cp("clusters.css", `${dist}/clusters.css`),
  cp("mesh.css", `${dist}/mesh.css`),
  cp("sessions.css", `${dist}/sessions.css`),
  cp("addhost.css", `${dist}/addhost.css`),
  cp("appwin.css", `${dist}/appwin.css`),
  cp("version.css", `${dist}/version.css`),
  // A docs page in a window of the Docs view loads this the first time one comes near the screen (#302).
  cp("docs-reader.css", `${dist}/docs-reader.css`),
  // The person's card (D283) loads its own styles when it is first wanted, so they are not part of the first screen (D188).
  cp("account.css", `${dist}/account.css`),
  cp("../../packages/ui/styles.css", `${dist}/ui.css`),
  cp("fonts", `${dist}/fonts`, { recursive: true, filter: (source) => !source.endsWith(".sh") && !source.endsWith(".py") }),
  cp("licenses", `${dist}/licenses`, { recursive: true }),
  // The app icons (favicon, home-screen icon) and the manifest that names them for browsers that install web apps.
  cp("icons", `${dist}/icons`, { recursive: true }),
  cp("manifest.webmanifest", `${dist}/manifest.webmanifest`),
  cp("../../THIRD_PARTY_NOTICES.md", `${dist}/THIRD_PARTY_NOTICES.md`),
  cp("node_modules/geist/dist/fonts/geist-sans/Geist-Variable.woff2", `${dist}/fonts/Geist-Variable.woff2`),
]);
// The pages for the version this build is (the app's ? links open them); plain HTML and CSS, outside the JS budget.
await buildDocs(`${dist}/docs`);
// Files the page loads on every visit get content-hashed names, so the server can cache them for good (fingerprint.ts, #573).
// Only what index.html links is renamed; the sheets that code loads by name later (account, appwin, ...) keep theirs.
/** The page as written in the source tree, before the build points it at hashed names and adds preload hints. */
const page = await Bun.file("index.html").text();
/** The style sheets the page links, relative to the output folder. */
const pageSheets = [...page.matchAll(/<link rel="stylesheet" href="\.\/([^"]+\.css)"/g)].map((match) => match[1]!);
/** The fonts the page preloads; the hint must follow the font file name the sheet fetches. */
const pageFonts = [...page.matchAll(/<link rel="preload" href="\.\/(fonts\/[^"]+\.woff2)"/g)].map((match) => match[1]!);
/** Old name to hashed name for every renamed file. */
const names = await fingerprintAssets(dist, pageSheets, "main.js");
/** The entry script's hashed file name. */
const entryName = names.get("main.js")!;
// The bundler's lists name the entry `main.js`; follow the rename so the chunk classes and the preload hints are about real files.
/** The bundler's outputs with the entry under its hashed name. */
const outputs = Object.fromEntries(Object.entries((build as unknown as { metafile: { outputs: Record<string, MetaOutput> } }).metafile.outputs).map(([path, out]) => [path.replace(/^\.\/main\.js$/, `./${entryName}`).replace(/^main\.js$/, entryName), out]));
/** The first screen and deferred assets, grouped for the transfer budget (D188). */
const classes = classifyChunks(outputs);
// Splitting the Paper texture can leave an empty Bun chunk with no importers.
// Drop only unreachable empty files. The transfer gate still rejects any unclassified code.
/** All runtime chunks known to the transfer gate. */
const classified = new Set([...classes.critical, ...classes.deferred, ...classes.onDemand]);
for (const output of build.outputs) {
  const name = output.path.split("/").at(-1)!;
  if (output.size === 0 && /^chunk-[0-9a-z]{8}\.js$/.test(name) && !classified.has(name)) await rm(output.path);
}
// The generated binding is loaded by name from the worker after its first request.
classes.onDemand.push(SEARCH_LOADER_PATH);
// The vault module's loader is fetched and checked when Secrets opens, never imported by the bundle (secrets-module.ts).
if (secretsModule) classes.onDemand.push(secretsModule.loader);
await Bun.write(`${dist}/chunks.json`, JSON.stringify(classes, null, 1));
// The first screen's code is fetched in parallel with the page instead of one import level per round trip (entry-preload.ts).
// A device that has signed in before also gets the code of the screen it is about to open, so the terminal does not wait for the session answer.
/** The files every visit needs at once: the entry and its static imports. */
const firstScreen = staticClosure(outputs, entryName);
/** The extra files a device that has signed in before needs next: the core screen, the product canvas and the terminal. */
const returningVisit = returningVisitChunks(outputs, ["src/core-screen.ts", "src/canvas/product.ts", "src/terminal.ts"], firstScreen);
/** The terminal engine's wasm, which the bundler copied under a content-hashed name (src/engine-wasm.ts): preloaded for a returning device, like the terminal's code. */
const engineFiles = build.outputs.filter((output) => output.kind === "asset" && /ghostty-vt-[^/]+\.wasm$/.test(output.path)).map((output) => output.path.split("/").at(-1)!);
if (engineFiles.length !== 1) throw new Error(`expected one engine wasm in the build, found ${engineFiles.length}`);
await Bun.write(`${dist}/index.html`, withReturningVisitPreload(withModulePreload(withHashedReferences(page, names, pageFonts), firstScreen), returningVisit, engineFiles));
// Tools ask for /favicon.ico by habit, whatever the page's <link> says; give them a real icon (#518).
await Bun.write(`${dist}/favicon.ico`, pngToIco(new Uint8Array(await Bun.file("icons/dark-32.png").arrayBuffer())));
/** The binding loads on the worker's first request, outside the page preload. */
const searchAssets = process.env.TRACER_SEARCH_ASSETS;
if (searchAssets) {
  await cp(searchAssets, `${dist}/search`, { recursive: true });
} else {
  const search = Bun.spawn(["../../scripts/build-search-wasm", `${dist}/search`], {
    stdout: "inherit", stderr: "inherit",
  });
  if (await search.exited !== 0) throw new Error("search WebAssembly build failed");
}
await verifySearchWorker(dist);
// The offline shell list goes last, when every file is final, and before the compressed copies, so the worker's copies carry it (#769).
/** The offline shell list just written: file count, total size, version and the fonts kept on first use, printed below. */
const shell = await writePrecache(dist);
console.log(`offline shell: ${shell.paths.length} files, ${shell.totalBytes} B, version ${shell.version}; fonts kept on first use: ${shell.fonts.length} files, ${shell.fontBytes} B`);
await precompress(dist);
console.log(`built ${build.outputs.map((output) => output.path.split("/").at(-1)).join(", ")}`);
