// SPDX-License-Identifier: AGPL-3.0-only
/** Bundle a common extension for the two Manifest V3 background hosts. */
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { deploymentOrigin, hostPattern } from "./src/channel";
import pkg from "./package.json";

/** Produce the minimum permissions and event contexts for each browser. */
function manifest(browser: "chromium" | "firefox", origin: string) {
  return {
    manifest_version: 3,
    name: "infraternal",
    version: pkg.version,
    incognito: "not_allowed",
    action: { default_title: "Open infraternal" },
    commands: { "open-product": { description: "Open infraternal" } },
    permissions: ["scripting"],
    optional_host_permissions: [hostPattern(origin)],
    content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
    ...(browser === "chromium" ? {
      background: { service_worker: "background.js", type: "module" },
      minimum_chrome_version: "148",
      message_serialization: "structured_clone",
    } : {
      background: { scripts: ["background.js"], type: "module" },
      browser_specific_settings: {
        gecko: { id: "browser-peer@infraternal.com", strict_min_version: "140.0", data_collection_permissions: { required: ["none"] } },
      },
    }),
  };
}

const [input, output = "dist"] = Bun.argv.slice(2);
if (!input) throw new Error("Usage: bun run build.ts https://your-deployment.example [output]");
/** One configured deployment is compiled into each target. */
const origin = deploymentOrigin(input);

/** Build the same entry points for both browsers with the right module settings. */
async function build(browser: "chromium" | "firefox"): Promise<void> {
  const outdir = join(output, browser);
  await mkdir(outdir, { recursive: true });
  const result = await Bun.build({
    entrypoints: ["src/background.ts", "src/content.ts"],
    target: "browser",
    outdir,
    format: "iife",
    minify: true,
    naming: { asset: "[name].[ext]" },
    define: { DEPLOYMENT_ORIGIN: JSON.stringify(origin) },
  });
  if (!result.success) throw new AggregateError(result.logs, `${browser} build failed`);
  await Bun.write(join(outdir, "manifest.json"), JSON.stringify(manifest(browser, origin), null, 2) + "\n");
}

await Promise.all([build("chromium"), build("firefox")]);
