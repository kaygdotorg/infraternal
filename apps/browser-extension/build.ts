// SPDX-License-Identifier: AGPL-3.0-only
/** Bundle the same source for both MV3 targets and produce stable, unsigned release inputs. */
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, utimes, writeFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import pkg from "./package.json";
import { fillStyles, pageStyles } from "./page-styles";

/** Keep Firefox updates tied to one permanent add-on ID. */
const firefoxId = "browser-peer@infraternal.com";
/** The signed package feed for the self-hosted Firefox release. */
const firefoxFeed = "https://infraternal.com/releases/browser-extension/firefox/updates.json";
/** The two manifest targets built from the same source. */
type Browser = "chromium" | "firefox";

/**
 * Apply the browser-specific permissions, worker entry point, and update rules.
 *
 * One package works for any server (#580, kayg 2026-12-08). It installs with no host access at all: the optional
 * pattern only bounds what the setup page may ask for, and the setup page asks for exactly one HTTPS origin.
 * `storage` is kept only so the first start after an update can move a choice an older version saved in
 * `storage.local` into the extension's own database and remove it there (`deployment.ts`); nothing trusted is kept in
 * `storage.local` (#830, docs/design/extension-auth.md Appendix C). `activeTab` lets a toolbar click suggest the
 * current tab's address, `scripting` puts the page bridge on the chosen server. None of these shows an install warning.
 *
 * `externally_connectable` with empty lists stops every other extension and every web page from messaging this one
 * (#830, D491). Without the key Chromium lets any extension connect, and only the absence of a listener would stand in
 * the way; with it, a listener added later still cannot be reached from outside. Firefox does not read the key (it would
 * warn at load), so it is Chromium only; there the guard is a test that no shipped code listens.
 */
function manifest(browser: Browser, version: string, release: boolean) {
  return {
    manifest_version: 3,
    name: "infraternal",
    description: "Connect a browser profile to your infraternal account.",
    version,
    incognito: "not_allowed",
    action: { default_title: "Open infraternal", default_icon: { 32: "icon-32.png" } },
    options_ui: { page: "setup.html", open_in_tab: true },
    icons: { 32: "icon-32.png", 192: "icon-192.png" },
    commands: { "open-product": { description: "Open infraternal" } },
    permissions: ["scripting", "storage", "activeTab"],
    optional_host_permissions: ["https://*/*"],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
    ...(browser === "chromium" ? {
      background: { service_worker: "background.js", type: "module" },
      minimum_chrome_version: "148",
      externally_connectable: { ids: [], matches: [] },
      message_serialization: "structured_clone",
    } : {
      background: { scripts: ["background.js"], type: "module" },
      browser_specific_settings: {
        gecko: {
          id: firefoxId,
          strict_min_version: "140.0",
          ...(release ? { update_url: firefoxFeed } : {}),
          data_collection_permissions: { required: ["authenticationInfo"] },
        },
      },
    }),
  };
}

/** The product's default font face, at the path its stylesheet (apps/tracer/style.css) names. */
const FONT = "fonts/maple-mono-nf/roman.latin.woff2";

/** The command line after `bun run build.ts`. */
const args = Bun.argv.slice(2);
/**
 * A release takes its version explicitly so store submissions and updates agree; a preview uses package.json's.
 * The preview version is only there because browsers require the manifest field: it stays fixed at 0.1.0 and is never
 * shown to people, in the page, the docs or package names (owner 2026-12-08: no version numbers on the extension yet).
 */
const release = args[0] === "--release";
/**
 * `--server <output>` is the preview build plus one zip per browser, named without a version. The name is historical:
 * servers offered these at /downloads/ until #952 (#931 Q10). Now scripts/release/extension-store builds them as the
 * packages the owner uploads to the browser stores, and no server serves them. No Firefox update feed: a store-listed
 * add-on is updated by its store.
 */
const server = args[0] === "--server";
const [output = "dist", releaseVersion, ...extra] = release || server ? args.slice(1) : args;
const version = release ? releaseVersion : pkg.version;
if (extra.length || (!release && releaseVersion) || !version || (!release && output.startsWith("https:")) ||
    (server && !args[1]) ||
    !/^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/.test(version) ||
    version === "0.0.0" || version.split(".").some((part) => Number(part) > 65_535)) {
  throw new Error("Use: bun run build.ts [output], bun run build.ts --server <output> or bun run build.ts --release <output> <major.minor.patch>. The server is chosen in the extension, not at build time.");
}
/**
 * `INFRATERNAL_EXTENSION_PREVIEW=1` adds the mockups awaiting the owner's sign-off (D452) to a developer preview: today the
 * fill menu (`fill.html`, #830 B4) with its mock data. The packages a server offers and the release inputs never carry
 * them, so the flag is refused with `--server` and `--release`.
 */
const preview = process.env.INFRATERNAL_EXTENSION_PREVIEW === "1";
if (preview && (release || server)) throw new Error("INFRATERNAL_EXTENSION_PREVIEW=1 is for developer previews only, never --server or --release");
/** Keep both browser outputs under one absolute output path. */
const root = resolve(output);
await mkdir(root, { recursive: true });

/** The files every package holds besides the bundled scripts, which `build` lists from the bundler's output. */
const STATIC_ENTRIES = ["icon-192.png", "icon-32.png", "manifest.json", FONT, "setup.css", "setup.html", "signature-core_bg.wasm"];

/** Pin ZIP entry order, timestamps, modes and compression so time and directory do not change the archive. */
async function archive(directory: string, finalPath: string, scripts: string[]): Promise<void> {
  const entries = [...scripts, ...STATIC_ENTRIES].sort();
  const epoch = new Date("2000-01-01T00:00:00Z");
  for (const entry of entries) {
    const path = join(directory, entry);
    await chmod(path, 0o644);
    await utimes(path, epoch, epoch);
  }
  const scratch = await mkdtemp(join(root, ".extension-"));
  try {
    const file = join(scratch, "input.zip");
    const zip = Bun.spawnSync(["zip", "-0", "-D", "-X", "-q", file, ...entries], {
      cwd: directory, env: { PATH: process.env.PATH, TZ: "UTC" }, stderr: "inherit",
    });
    if (zip.exitCode !== 0) throw new Error("Could not create the extension ZIP");
    await copyFile(file, finalPath);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

/** Package a browser build with the same locally built WASM in both channels. */
async function build(browser: Browser, signature: string): Promise<void> {
  const outdir = join(root, browser);
  await mkdir(outdir, { recursive: true });
  /** What both bundles share: the browser, the minifier and the locally built signer. */
  const common = {
    target: "browser" as const,
    outdir,
    minify: true,
    plugins: [{
      name: "extension-signature",
      setup(builder: Bun.PluginBuilder) {
        builder.onResolve({ filter: /^#extension-signature$/ }, () => ({ path: join(signature, "signature-core.js") }));
      },
    }],
    define: { TARGET_BROWSER: JSON.stringify(browser) },
  };
  // Classic scripts: the content script and the head scheme script cannot be modules (a content script is never a
  // module; a module in the head would run after the first paint). The background worker stays with them.
  const classic = await Bun.build({
    ...common,
    entrypoints: ["src/background.ts", "src/content.ts", "src/scheme.ts"],
    format: "iife",
    // The worker imports the browser peer WASM as a file; it keeps its own name, which the opener loads (engine.ts).
    naming: { entry: "[name].[ext]", asset: "[name].[ext]" },
  });
  if (!classic.success) throw new AggregateError(classic.logs, `${browser} build failed`);
  // The setup page and its backdrop worker as modules split into shared chunks: both use the glyph-field renderer,
  // which the page needs for its no-worker fallback and the worker for drawing, so it ships once instead of twice.
  // Flat entry names: the backdrop loads its worker as `faulty-terminal.worker.js` next to the page.
  const page = await Bun.build({
    ...common,
    entrypoints: ["src/setup.ts", "../../packages/ui/src/faulty-terminal.worker.ts", ...(preview ? ["src/fill-preview.ts"] : [])],
    format: "esm",
    splitting: true,
    naming: { entry: "[name].[ext]", chunk: "shared-[hash].[ext]", asset: "[name].[ext]" },
  });
  if (!page.success) throw new AggregateError(page.logs, `${browser} build failed`);
  /** Every bundled script, as a path inside the package. */
  const scripts = [...classic.outputs, ...page.outputs].map((output) => relative(outdir, output.path));
  await Bun.write(join(outdir, "manifest.json"), JSON.stringify(manifest(browser, version!, release), null, 2) + "\n");
  await Promise.all([
    copyFile("../tracer/icons/dark-32.png", join(outdir, "icon-32.png")),
    copyFile("../tracer/icons/dark-192.png", join(outdir, "icon-192.png")),
    copyFile(join(signature, "signature-core_bg.wasm"), join(outdir, "signature-core_bg.wasm")),
    copyFile("src/setup.html", join(outdir, "setup.html")),
    mkdir(join(outdir, "fonts/maple-mono-nf"), { recursive: true })
      .then(() => copyFile("../tracer/fonts/maple-mono-nf/roman.latin.woff2", join(outdir, FONT))),
    writeFile(join(outdir, "setup.css"), await pageStyles()),
    ...(preview ? [copyFile("src/fill.html", join(outdir, "fill.html")), fillStyles().then((css) => writeFile(join(outdir, "fill.css"), css))] : []),
  ]);
  if (release) {
    const channel = browser === "chromium" ? "chrome-private" : "firefox-signing";
    await archive(outdir, join(root, `infraternal-${channel}-${version}.zip`), scripts);
  } else if (server) {
    await archive(outdir, join(root, `infraternal-browser-extension-${browser}.zip`), scripts);
  }
}

process.umask(0o022);
/** Allow a build job to reuse signer assets made from this checkout. */
const suppliedSignature = process.env.INFRATERNAL_EXTENSION_SIGNATURE_ASSETS;
/** Keep automatically built signer assets in a private directory until packaging finishes. */
const signature = suppliedSignature ? resolve(suppliedSignature) : await mkdtemp(join(root, ".signature-"));
try {
  if (!suppliedSignature) {
    const child = Bun.spawn(["../../scripts/build-extension-signature-wasm", signature], { stdout: "inherit", stderr: "inherit" });
    if (await child.exited !== 0) throw new Error("Could not build the extension signer");
  }
  await Promise.all([build("chromium", signature), build("firefox", signature)]);
} finally {
  if (!suppliedSignature) await rm(signature, { recursive: true, force: true });
}
