// SPDX-License-Identifier: AGPL-3.0-only
/** Verify the unsigned release inputs and exercise a versioned feed with throwaway release keys. */
import { expect, test } from "bun:test";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { onRequest } from "../website/functions/releases/[[path]].js";

/** The permanent ID used by Firefox to find updates. */
const addonId = "browser-peer@infraternal.com";
/** The public URL Firefox polls for a later version. */
const feed = "https://infraternal.com/releases/browser-extension/firefox/updates.json";
/** The build entry point expects the extension directory as its working directory. */
const root = import.meta.dir;

/** Build exactly the release input command in a private directory. */
async function build(output: string, version: string): Promise<void> {
  const child = Bun.spawn([process.execPath, "run", "build.ts", "--release", output, version], { cwd: root, stderr: "pipe" });
  const [result, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
  if (result !== 0) throw new Error(stderr);
}

test("both unsigned inputs are reproducible and the Firefox website feed can advance N to N+1", async () => {
  const temporary = await mkdtemp(join(tmpdir(), "extension-build-"));
  try {
    const n = join(temporary, "n");
    const repeat = join(temporary, "repeat");
    const next = join(temporary, "next");
    await Promise.all([build(n, "0.1.0"), build(repeat, "0.1.0"), build(next, "0.1.1")]);
    for (const channel of ["chrome-private", "firefox-signing"]) {
      const name = `infraternal-${channel}-0.1.0.zip`;
      expect(await Bun.file(join(n, name)).bytes()).toEqual(await Bun.file(join(repeat, name)).bytes());
    }
    // The setup page and its backdrop worker share one renderer chunk instead of each bundling a copy (#784).
    for (const browser of ["chromium", "firefox"]) {
      const shared = (await readdir(join(n, browser))).filter((file) => /^shared-[\w-]+\.js$/.test(file));
      expect(shared).toHaveLength(1);
      for (const entry of ["setup.js", "faulty-terminal.worker.js"]) {
        expect(await Bun.file(join(n, browser, entry)).text()).toContain(`"./${shared[0]}"`);
      }
    }
    // The browser peer WASM ships inside each package under the fixed name the worker loads (#784 U7a, engine.ts),
    // byte for byte the vendored build, so a store or a signer reviews exactly the module that runs.
    const peer = await Bun.file(join(root, "../../packages/browser-peer/vendor/infraternal_browser_peer_bg.wasm")).bytes();
    for (const browser of ["chromium", "firefox"]) {
      expect(await Bun.file(join(n, browser, "infraternal_browser_peer_bg.wasm")).bytes()).toEqual(peer);
      expect(await Bun.file(join(n, browser, "background.js")).text()).not.toContain("infraternal_browser_peer_bg-");
    }
    const wasm = (directory: string, browser: string) => Bun.file(join(directory, browser, "signature-core_bg.wasm")).bytes();
    const chromium = await wasm(n, "chromium");
    expect(chromium.subarray(0, 4)).toEqual(new Uint8Array([0, 97, 115, 109]));
    expect(await wasm(n, "firefox")).toEqual(chromium);

    const older = await Bun.file(join(n, "firefox", "manifest.json")).json();
    const newer = await Bun.file(join(next, "firefox", "manifest.json")).json();
    // One package for any server: no host access at install, only the bound of what setup may ask for.
    expect(older.optional_host_permissions).toEqual(["https://*/*"]);
    expect(newer.optional_host_permissions).toEqual(["https://*/*"]);
    expect(older.host_permissions).toBeUndefined();
    expect(older.permissions).toEqual(["scripting", "storage", "activeTab"]);
    expect(older.browser_specific_settings.gecko.update_url).toBe(feed);
    expect(newer.browser_specific_settings.gecko.update_url).toBe(feed);
    expect(older.browser_specific_settings.gecko.id).toBe(addonId);
    expect(newer.browser_specific_settings.gecko.id).toBe(addonId);

    // The test key verifies fixture bytes and hash continuity. Mozilla issues the browser-trusted XPI signature.
    const key = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    const objects = new Map<string, Uint8Array>();
    const signed = new Map<string, ArrayBuffer>();
    const encoder = new TextEncoder();
    async function advance(version: string, directory: string): Promise<void> {
      const archive = await Bun.file(join(directory, `infraternal-firefox-signing-${version}.zip`)).bytes();
      const path = `releases/${version}/browser-extension/infraternal.xpi`;
      objects.set(path, archive);
      signed.set(path, await crypto.subtle.sign("Ed25519", key.privateKey, archive));
      objects.set(new URL(feed).pathname.slice(1), encoder.encode(JSON.stringify({
        addons: { [addonId]: { updates: [{
          version, update_link: `https://infraternal.com/${path}`,
          update_hash: "sha256:" + new Bun.CryptoHasher("sha256").update(archive).digest("hex"),
        }] } },
      })));
    }

    const fetch = (url: string) => {
      const object = (path: string) => {
        const body = objects.get(path);
        return body && { body, size: body.length, httpEtag: '"fixture"', uploaded: new Date(0) };
      };
      return onRequest({
        request: new Request(url, url.endsWith(".xpi") ? { headers: { "If-Match": "\"fixture\"" } } : undefined),
        params: { path: new URL(url).pathname.slice("/releases/".length).split("/") },
        env: { RELEASES: { head: async (path: string) => object(path), get: async (path: string) => object(path) } },
      });
    };
    await advance(older.version, n);
    const first = await (await fetch(feed)).json();
    expect(first.addons[addonId].updates[0].version).toBe("0.1.0");

    await advance(newer.version, next);
    const response = await fetch(feed);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const nextFeed = await response.json();
    const update = nextFeed.addons[addonId].updates[0];
    expect(update.version).toBe("0.1.1");
    const downloaded = await fetch(update.update_link);
    expect(downloaded.headers.get("content-type")).toBe("application/x-xpinstall");
    const bytes = await downloaded.bytes();
    expect(update.update_hash).toBe("sha256:" + new Bun.CryptoHasher("sha256").update(bytes).digest("hex"));
    const path = new URL(update.update_link).pathname.slice(1);
    expect(await crypto.subtle.verify("Ed25519", key.publicKey, signed.get(path)!, bytes)).toBe(true);
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}, 120_000);
