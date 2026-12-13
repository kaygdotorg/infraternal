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

/** Run build.ts with `args` from the extension directory and fail with its error output. */
async function run(args: string[]): Promise<void> {
  const child = Bun.spawn([process.execPath, "run", "build.ts", ...args], { cwd: root, stderr: "pipe" });
  const [result, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
  if (result !== 0) throw new Error(stderr);
}

/** Build exactly the release input command in a private directory. */
async function build(output: string, version: string): Promise<void> {
  await run(["--release", output, version]);
}

/**
 * List the entry names of a ZIP from its central directory. The test has no unzip tool, and the packages are
 * stored (`zip -0`) with no ZIP64 or comment, so the end record is the last 22 bytes.
 */
function zipNames(bytes: Uint8Array): string[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = bytes.length - 22;
  if (view.getUint32(end, true) !== 0x06054b50) throw new Error("not a plain ZIP");
  const count = view.getUint16(end + 10, true);
  let at = view.getUint32(end + 16, true);
  const names: string[] = [];
  for (let i = 0; i < count; i++) {
    if (view.getUint32(at, true) !== 0x02014b50) throw new Error("bad central directory");
    const name = view.getUint16(at + 28, true), extra = view.getUint16(at + 30, true), note = view.getUint16(at + 32, true);
    names.push(new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + name)));
    at += 46 + name + extra + note;
  }
  return names;
}

// The store packages (`--server`, #952): what scripts/release/extension-store builds for upload to the browser stores
// (servers served them at /downloads/ until #931 Q10). They are the plain preview build zipped, with no Firefox update
// feed (a store-listed add-on is updated by its store) and the fixed preview version, which is never shown to people.
test("the server download is one reproducible, loadable zip per browser with no update feed", async () => {
  const temporary = await mkdtemp(join(tmpdir(), "extension-download-"));
  try {
    const first = join(temporary, "first");
    const again = join(temporary, "again");
    await Promise.all([run(["--server", first]), run(["--server", again])]);
    for (const browser of ["chromium", "firefox"]) {
      const name = `infraternal-browser-extension-${browser}.zip`;
      const bytes = await Bun.file(join(first, name)).bytes();
      expect(bytes).toEqual(await Bun.file(join(again, name)).bytes());
      const names = zipNames(bytes);
      // Every file sits at the zip's root, so the unzipped folder is the one the browser loads.
      for (const entry of ["manifest.json", "background.js", "content.js", "setup.html", "setup.js", "signature-core_bg.wasm"]) {
        expect(names).toContain(entry);
      }
      // The mockups awaiting sign-off (D452) are never in a package a server offers.
      for (const entry of ["fill.html", "fill.css", "fill-preview.js"]) expect(names).not.toContain(entry);
      const manifest = JSON.parse(await Bun.file(join(first, browser, "manifest.json")).text());
      expect(manifest.version).toBe("0.1.0");
      expect(manifest.browser_specific_settings?.gecko?.update_url).toBeUndefined();
    }
    // Only the two packages and the two unpacked folders: nothing else for the web build to copy by mistake.
    expect((await readdir(first)).sort()).toEqual([
      "chromium", "firefox", "infraternal-browser-extension-chromium.zip", "infraternal-browser-extension-firefox.zip",
    ]);
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}, 120_000);

// No other extension and no web page may message this one (#830, #784, D491). Chromium lets every other extension
// connect unless the manifest says otherwise, so the Chromium manifest declares the key with empty allow lists.
// Firefox does not read the key (it would only warn), so there the guard is that nothing listens; see the next test.
test("the Chromium manifest lets no other extension or web page connect; the Firefox one omits the key", async () => {
  const temporary = await mkdtemp(join(tmpdir(), "extension-external-"));
  try {
    await run(["--server", temporary]);
    const chromium = await Bun.file(join(temporary, "chromium", "manifest.json")).json();
    expect(chromium.externally_connectable).toEqual({ ids: [], matches: [] });
    const firefox = await Bun.file(join(temporary, "firefox", "manifest.json")).json();
    expect(firefox.externally_connectable).toBeUndefined();
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}, 120_000);

// The guard that holds in every browser: the shipped code never listens for messages from outside the extension.
test("no shipped code listens for messages from other extensions or web pages", async () => {
  const listeners: string[] = [];
  for (const file of await readdir(join(root, "src"), { recursive: true })) {
    if (!file.endsWith(".ts") || file.endsWith(".test.ts")) continue;
    const text = await Bun.file(join(root, "src", file)).text();
    if (/on(Message|Connect)External/u.test(text)) listeners.push(file);
  }
  expect(listeners).toEqual([]);
});

// The preview flag adds mockups awaiting the owner's sign-off (D452) to a developer build only (#830 B4).
test("the preview flag is refused for the server download and the release inputs", async () => {
  for (const args of [["--server", "unused"], ["--release", "unused", "0.1.1"]]) {
    const child = Bun.spawn([process.execPath, "run", "build.ts", ...args], {
      cwd: root, stderr: "pipe", env: { ...process.env, INFRATERNAL_EXTENSION_PREVIEW: "1" },
    });
    const [result, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
    expect(result).not.toBe(0);
    expect(stderr).toContain("developer previews only");
  }
});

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
