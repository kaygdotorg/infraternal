// SPDX-License-Identifier: AGPL-3.0-only
/** Bundle the same source for both MV3 targets and produce stable, unsigned release inputs. */
import { chmod, copyFile, mkdir, mkdtemp, rm, utimes } from "node:fs/promises";
import { join, resolve } from "node:path";
import { deploymentOrigin, hostPattern } from "./src/channel";
import pkg from "./package.json";

/** Keep Firefox updates tied to one permanent add-on ID. */
const firefoxId = "browser-peer@infraternal.com";
/** The signed package feed for the self-hosted Firefox release. */
const firefoxFeed = "https://infraternal.com/releases/browser-extension/firefox/updates.json";
/** The two manifest targets built from the same source. */
type Browser = "chromium" | "firefox";

/** Apply the browser-specific permissions, worker entry point, and update rules. */
function manifest(browser: Browser, version: string, grant: string | undefined, release: boolean) {
  return {
    manifest_version: 3,
    name: "infraternal",
    description: "Connect a browser profile to your infraternal account.",
    version,
    incognito: "not_allowed",
    action: { default_title: "Open infraternal", default_icon: { 32: "icon-32.png" } },
    icons: { 32: "icon-32.png", 192: "icon-192.png" },
    commands: { "open-product": { description: "Open infraternal" } },
    permissions: ["scripting"],
    optional_host_permissions: grant ? [grant] : [],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
    ...(browser === "chromium" ? {
      background: { service_worker: "background.js", type: "module" },
      minimum_chrome_version: "148",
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

const [input, output = "dist", releaseVersion, ...extra] = Bun.argv.slice(2);
/** Choose a generic release or a preview pinned to one deployment. */
const release = input === "--release";
/** Take release versions explicitly so store submissions and updates agree. */
const version = release ? releaseVersion : pkg.version;
if (!input || extra.length || (!release && releaseVersion) || !version ||
    !/^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/.test(version) ||
    version === "0.0.0" || version.split(".").some((part) => Number(part) > 65_535)) {
  throw new Error("Use: bun run build.ts <HTTPS deployment> [output] or bun run build.ts --release <output> <major.minor.patch>");
}

/** Preview packages request access to one deployment selected at build time. */
const origin = release ? undefined : deploymentOrigin(input);
/** Keep both browser outputs under one absolute output path. */
const root = resolve(output);
await mkdir(root, { recursive: true });

/** Pin ZIP entry order, timestamps, modes and compression so time and directory do not change the archive. */
async function archive(directory: string, finalPath: string): Promise<void> {
  const entries = ["background.js", "content.js", "icon-192.png", "icon-32.png", "manifest.json", "signature-core_bg.wasm"];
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
  const grant = origin ? hostPattern(origin, browser === "chromium") : undefined;
  const result = await Bun.build({
    entrypoints: ["src/background.ts", "src/content.ts"],
    target: "browser",
    outdir,
    format: "iife",
    minify: true,
    naming: { asset: "[name].[ext]" },
    plugins: [{
      name: "extension-signature",
      setup(builder) {
        builder.onResolve({ filter: /^#extension-signature$/ }, () => ({ path: join(signature, "signature-core.js") }));
      },
    }],
    define: {
      DEPLOYMENT_ORIGIN: origin ? JSON.stringify(origin) : "undefined",
      DEPLOYMENT_GRANT: grant ? JSON.stringify(grant) : "undefined",
    },
  });
  if (!result.success) throw new AggregateError(result.logs, `${browser} build failed`);
  await Bun.write(join(outdir, "manifest.json"), JSON.stringify(manifest(browser, version!, grant, release), null, 2) + "\n");
  await Promise.all([
    copyFile("../tracer/icons/dark-32.png", join(outdir, "icon-32.png")),
    copyFile("../tracer/icons/dark-192.png", join(outdir, "icon-192.png")),
    copyFile(join(signature, "signature-core_bg.wasm"), join(outdir, "signature-core_bg.wasm")),
  ]);
  if (release) {
    const channel = browser === "chromium" ? "chrome-private" : "firefox-signing";
    await archive(outdir, join(root, `infraternal-${channel}-${version}.zip`));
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
