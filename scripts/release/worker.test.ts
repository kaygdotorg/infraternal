/** Tests the owner-authored channel Worker with an in-memory bucket and ephemeral in-memory signing key [224,226]. */
import { expect, spyOn, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import worker from "../../apps/release-signer/src/index.js";
// The Worker's composite core, built by scripts/build-release-signer-wasm (#823).
import { initSync, release_public_key } from "../../apps/release-signer/src/generated/release-core.js";
import { onRequest as serveRelease } from "../../apps/website/functions/releases/[[path]].js";
const enc = new TextEncoder();
/** The complete set of human-readable notices covered by every new signature. */
const licenseNotices=[
 "licenses/libghostty-vt/README.md",
 "licenses/libghostty-vt/Unicode-3.0.txt",
 "licenses/libghostty-vt/aro-MIT.txt",
 "licenses/libghostty-vt/highway-Apache-2.0.txt",
 "licenses/libghostty-vt/highway-BSD-3-Clause.txt",
 "licenses/libghostty-vt/libghostty-vt-MIT.txt",
 "licenses/libghostty-vt/simdutf-Apache-2.0.txt",
 "licenses/libghostty-vt/simdutf-MIT.txt",
 "licenses/libghostty-vt/translate_c-MIT.txt",
 "licenses/libghostty-vt/uucode-MIT.txt",
 "licenses/libghostty-vt/wuffs-Apache-2.0.txt",
 "licenses/libghostty-vt/wuffs-MIT.txt",
];
// The Worker runtime supplies this method; the local stand-in compares digests only.
Object.defineProperty(crypto.subtle,"timingSafeEqual", { value: (a: Uint8Array,b: Uint8Array) => a.length===b.length && a.every((v,i)=>v===b[i]) });
/** Carry a distinct tag for each fixture body so a conditional put can detect a change. */
function object(bytes: Uint8Array, customMetadata?: Record<string, string>) {
 return {
  body: bytes,
  size: bytes.byteLength,
  uploaded: new Date("2026-11-29T00:00:00Z"),
  customMetadata,
  arrayBuffer: async () => bytes.buffer,
  text: async () => new TextDecoder().decode(bytes),
  httpEtag: `"${Buffer.from(bytes).toString("base64")}"`,
 };
}
/** Verify the actual Worker bytes with the same OpenSSH verifier as the installer. */
function checkPointer(pointer: { version: string; channel: string }, proof: string, publicKey: string) {
 const directory = mkdtempSync(join(tmpdir(), "signed-pointer-"));
 try {
  const signer = join(directory, "allowed_signers");
  const signature = join(directory, "pointer.sig");
  writeFileSync(signer, `release@infraternal.com namespaces="infraternal-channel" ${publicKey}\n`);
  const body = proof.match(/.{1,70}/g)?.join("\n");
  expect(body).toBeDefined();
  writeFileSync(signature, `-----BEGIN SSH SIGNATURE-----\n${body}\n-----END SSH SIGNATURE-----\n`);
  const check = Bun.spawnSync([
   "ssh-keygen", "-Y", "verify", "-f", signer, "-I", "release@infraternal.com",
   "-n", "infraternal-channel", "-s", signature,
  ], { stdin: enc.encode(`${pointer.channel}\n${pointer.version}\n`), stdout: "pipe", stderr: "pipe" });
  expect(check.exitCode).toBe(0);
 } finally {
  rmSync(directory, { recursive: true, force: true });
 }
}
/** Builds the in-memory release bucket and signing key used by these tests. */
async function fixture(version: string) {
 const pair=await crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
 const raw=new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));
 const der=new Uint8Array(await crypto.subtle.exportKey("pkcs8",pair.privateKey));
 const blob=new Uint8Array(51); blob.set([0,0,0,11]);blob.set(enc.encode("ssh-ed25519"),4);blob.set([0,0,0,32],15);blob.set(raw,19);
 const store=new Map<string,Uint8Array>([[`releases/${version}/VERSION`,enc.encode(version+"\n")],[`releases/${version}/infraternal`,enc.encode("fixture")]]);
 const metadata = new Map<string, Record<string, string>>();
 /** Read the body and tags from the same fixture object. */
 const read = async (name: string) => store.has(name) ? object(store.get(name)!, metadata.get(name)) : null;
 for (const arch of ["x86_64", "aarch64"]) {
  store.set(`releases/${version}/infraternal-${arch}-musl`, enc.encode(`fixture-${arch}-host`));
  store.set(`releases/${version}/infraternal-${arch}-session-musl`, enc.encode(`fixture-${arch}-session`));
 }
 for (const name of ["infraternal-aarch64-darwin", "infraternal-macos-arm64.zip", "infraternal-web.tar",
   "proxy-traefik-darwin-amd64.json", "proxy-traefik-darwin-arm64.json",
   "proxy-traefik-linux-amd64.json", "proxy-traefik-linux-arm64.json"]) {
  store.set(`releases/${version}/${name}`, enc.encode(`fixture-${name}`));
 }
 store.set(`releases/${version}/MACOS-BUILD`, enc.encode(`source ${"a".repeat(40)}\nversion ${version}\nnotarization Accepted\n`));
 initSync({ module: await WebAssembly.compile(await Bun.file(new URL("../../apps/release-signer/src/generated/release-core_bg.wasm", import.meta.url)).arrayBuffer()) });
 const seeds=crypto.getRandomValues(new Uint8Array(64));
 const env={ CALLER_TOKEN:"fixture",SIGNING_KEY:`-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64")}\n-----END PRIVATE KEY-----`,PUBLIC_KEY:`ssh-ed25519 ${Buffer.from(blob).toString("base64")}`,
 COMPOSITE_SIGNING_KEY:Buffer.from(seeds).toString("base64") as string | undefined,
 COMPOSITE_PUBLIC_KEY:`release@infraternal.com mldsa65-ed25519 ${Buffer.from(release_public_key(seeds)).toString("base64")} fixture`,
 BUILDS: {
  head: read,
  get: read,
  list: async ({ prefix }: { prefix: string }) => ({
   objects: [...store.keys()].filter((key) => key.startsWith(prefix)).map((key) => ({ key })),
   truncated: false,
  }),
  async put(name: string, body: string | Uint8Array, options?: { onlyIf?: Headers; customMetadata?: Record<string, string> }) {
   const before = store.get(name);
   const expected = options?.onlyIf?.get("If-Match");
   if (expected && (!before || object(before).httpEtag !== expected)) return null;
   if (before && options?.onlyIf?.get("If-None-Match") === "*") return null;
   const bytes = typeof body === "string" ? enc.encode(body) : new Uint8Array(body);
   store.set(name, bytes);
   if (options?.customMetadata) metadata.set(name, options.customMetadata);
   else metadata.delete(name);
   return object(bytes, metadata.get(name));
  },
 } };
 for (const name of licenseNotices) store.set("releases/" + version + "/" + name,enc.encode("license fixture: " + name));
 return {env,store};
}
test("serves the changing Firefox update feed and a versioned XPI", async () => {
  const feed = "releases/browser-extension/firefox/updates.json";
  const xpi = "releases/0.1.0/browser-extension/infraternal-firefox.xpi";
  const body = enc.encode("fixture");
  const bucket = { head: async () => object(body), get: async () => object(body) };
  for (const [path, mediaType, cache] of [
    [feed, "application/json", "no-store"],
    [xpi, "application/x-xpinstall", "public, max-age=31536000, immutable"],
  ]) {
    const response = await serveRelease({
      request: new Request(`https://infraternal.com/${path}`, { method: "HEAD" }),
      env: { RELEASES: bucket },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Type")).toBe(mediaType);
    expect(response.headers.get("Cache-Control")).toBe(cache);
  }
  const sibling = await serveRelease({
    request: new Request("https://infraternal.com/releases/browser-extension/firefox/other.json"),
    env: { RELEASES: bucket },
  });
  expect(sibling.status).toBe(404);
});

for(const [version,channel] of [["0.1.0","stable"],["edge-20261011T071500Z","edge"]]) {
 test(`signs ${channel} and writes its channel pointer`,async()=>{
  const {env,store}=await fixture(version);
  const response=await worker.fetch(new Request("http://127.0.0.1/sign",{method:"POST",headers:{authorization:"Bearer fixture"},body:JSON.stringify({version})}),env);
  expect(response.status).toBe(200);
  const entry=await response.json();expect(entry.channel).toBe(channel);expect(entry.version).toBe(version);
  const path = `releases/channels/${channel}.json`;
  const pointer=JSON.parse(new TextDecoder().decode(store.get(path)));
  expect(pointer).toEqual(entry);
  expect(Object.keys(pointer).sort()).toEqual(["channel", "files", "signed_at", "sums_sha256", "version"]);
  let signature: string | null = null;
  for (const method of ["GET", "HEAD"]) {
   const response = await serveRelease({
    request: new Request(`https://infraternal.com/${path}`, { method }),
    env: { RELEASES: env.BUILDS },
   });
   expect(response.status).toBe(200);
   const header = response.headers.get("X-Infraternal-Channel-Signature");
   expect(header).not.toBeNull();
   if (method === "GET") {
    expect(await response.json()).toEqual(pointer);
    signature = header;
   } else {
    expect(header).toBe(signature);
   }
  }
  checkPointer(pointer, signature!, env.PUBLIC_KEY);
  expect(store.has(`releases/${version}/SHA256SUMS.sig`)).toBe(true);
  // The raw composite signature every infraternal binary checks (#823).
  expect(store.get(`releases/${version}/SHA256SUMS.csig`)?.length).toBe(3373);
  const sums=new TextDecoder().decode(store.get(`releases/${version}/SHA256SUMS`));
  for (const arch of ["x86_64", "aarch64"]) {
   const name=`infraternal-${arch}-session-musl`;
   const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",store.get(`releases/${version}/${name}`)!));
   const hex=[...digest].map(byte=>byte.toString(16).padStart(2,"0")).join("");
   expect(entry.files).toContain(name);
   expect(sums).toContain(`${hex}  ${name}\n`);
  }
  for (const name of licenseNotices) {
   const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",store.get("releases/" + version + "/" + name)!));
   const hex=[...digest].map(byte=>byte.toString(16).padStart(2,"0")).join("");
   expect(entry.files).toContain(name);
   expect(sums).toContain(hex + "  " + name + "\n");
  }
  expect([...store.keys()].filter(k=>k.startsWith("releases/channels/")).length).toBe(1);
 });
}
test("refuses to sign without a matching composite key (#823)",async()=>{
 for (const change of ["missing", "other"]) {
  const {env,store}=await fixture("0.3.0");
  if (change === "missing") env.COMPOSITE_SIGNING_KEY = undefined;
  else env.COMPOSITE_SIGNING_KEY = Buffer.from(crypto.getRandomValues(new Uint8Array(64))).toString("base64");
  const response=await worker.fetch(new Request("http://127.0.0.1/sign",{method:"POST",headers:{authorization:"Bearer fixture"},body:JSON.stringify({version:"0.3.0"})}),env);
  expect(response.status).toBe(500);
  const text = await response.text();
  expect(text).toContain("COMPOSITE_SIGNING_KEY");
  expect(text).not.toContain(env.COMPOSITE_SIGNING_KEY ?? "never");
  expect(store.has("releases/0.3.0/SHA256SUMS.sig")).toBe(false);
  expect(store.has("releases/0.3.0/SHA256SUMS.csig")).toBe(false);
 }
});
test("refuses to sign a release that omits any engine or dependency notice",async()=>{
 const {env,store}=await fixture("0.2.0");
 store.delete("releases/0.2.0/licenses/libghostty-vt/Unicode-3.0.txt");
 const response=await worker.fetch(new Request("http://127.0.0.1/sign",{method:"POST",headers:{authorization:"Bearer fixture"},body:JSON.stringify({version:"0.2.0"})}),env);
 expect(response.status).toBe(409);
 expect(store.has("releases/0.2.0/SHA256SUMS.sig")).toBe(false);
});
test("leaves the old channel pointer in place when the Mac bundle or receipt is invalid", async () => {
 const version = "edge-20261011T071500Z";
 for (const missing of [true, false]) {
  const { env, store } = await fixture(version);
  const pointer = "releases/channels/edge.json";
  const previous = JSON.stringify({ version: "edge-20261010T071500Z", channel: "edge" });
  store.set(pointer, enc.encode(previous));
  if (missing) store.delete(`releases/${version}/infraternal-macos-arm64.zip`);
  else store.set(`releases/${version}/MACOS-BUILD`, enc.encode("notarization Invalid\n"));
  const response = await worker.fetch(new Request("http://127.0.0.1/sign", {
   method: "POST", headers: { authorization: "Bearer fixture" }, body: JSON.stringify({ version }),
  }), env);
  expect(response.status).toBe(409);
  expect(await response.text()).toContain(missing ? "missing required payloads" : "no matching notarized macOS receipt");
  expect(store.has(`releases/${version}/SHA256SUMS.sig`)).toBe(false);
  expect(new TextDecoder().decode(store.get(pointer))).toBe(previous);
 }
});
test("refuses versions outside stable and UTC edge forms before bucket work",async()=>{
 const {env}=await fixture("0.1.0");
 for (const version of ["1.2.3-rc1","edge-20261011t071500Z","edge-20261011T071500z","../1.2.3"]) {
  const response=await worker.fetch(new Request("http://127.0.0.1/sign",{method:"POST",headers:{authorization:"Bearer fixture"},body:JSON.stringify({version})}),env);
  expect(response.status).toBe(400);
 }
});

/** Make a request to the local Worker fixture without going through an HTTP listener. */
function request(path: string, body: object, authorization = "Bearer fixture"): Request {
 return new Request(`http://127.0.0.1${path}`, {
  method: "POST", headers: { authorization }, body: JSON.stringify(body),
 });
}

test("only accepts the Bearer scheme and compares fixed-width digests for any token length", async () => {
 const { env } = await fixture("0.2.0");
 expect((await worker.fetch(request("/sign", { version: "" }, "fixture"), env)).status).toBe(401);
 const digest = spyOn(crypto.subtle, "digest");
 try {
  expect((await worker.fetch(request("/sign", { version: "" }, "Bearer wrong-length"), env)).status).toBe(401);
  expect(digest).toHaveBeenCalledTimes(2);
 } finally {
  digest.mockRestore();
 }
});

test("refuses to sign a version older than the channel head", async () => {
 for (const [version, head, channel] of [
  ["0.9.0", "0.10.0", "stable"],
  ["edge-20261128T090000Z", "edge-20261129T000000Z", "edge"],
 ]) {
  const { env, store } = await fixture(version!);
  const pointer = `releases/channels/${channel}.json`;
  const current = JSON.stringify({ version: head, channel });
  store.set(pointer, enc.encode(current));
  const response = await worker.fetch(request("/sign", { version }), env);
  expect(response.status).toBe(409);
  expect(new TextDecoder().decode(store.get(pointer))).toBe(current);
  expect(store.has(`releases/${version}/SHA256SUMS.sig`)).toBe(false);
 }
});

test("requires a separate owner credential and records an authorised rollback", async () => {
 const version = "0.9.0";
 const { env, store } = await fixture(version);
 const ownerEnv = { ...env, ROLLBACK_TOKEN: "test-owner-rollback" };
 expect((await worker.fetch(request("/sign", { version }), ownerEnv)).status).toBe(200);
 const pointer = "releases/channels/stable.json";
 store.set(pointer, enc.encode(JSON.stringify({ version: "0.10.0", channel: "stable" })));
 const rollback = { version, reason: "Release health check failed" };
 const index = store.get("releases/index.json");
 expect((await worker.fetch(request("/rollback", rollback), ownerEnv)).status).toBe(401);
 const audit = spyOn(console, "warn").mockImplementation(() => {});
 try {
  const response = await worker.fetch(request("/rollback", rollback, "Bearer test-owner-rollback"), ownerEnv);
  expect(response.status).toBe(200);
  expect(JSON.parse(new TextDecoder().decode(store.get(pointer))).version).toBe(version);
  expect(store.get("releases/index.json")).toBe(index);
  expect(audit).toHaveBeenCalled();
 } finally {
  audit.mockRestore();
 }
});

test("uses a conditional ETag write when appending to the public index", async () => {
 const version = "0.2.0";
 const index = "releases/index.json";
 const { env, store } = await fixture(version);
 const former = { version: "0.1.0", signed_at: "2026-11-01T00:00:00.000Z" };
 const concurrent = { version: "edge-20261101T000000Z", signed_at: "2026-11-01T00:00:00.000Z" };
 store.set(index, enc.encode(JSON.stringify([former])));
 let etag = "original";
 let writes = 0;
 const get = env.BUILDS.get;
 const put = env.BUILDS.put;
 const builds = {
  ...env.BUILDS,
  async get(name: string) {
   const data = await get(name);
   return data && name === index ? { ...data, etag, httpEtag: `"${etag}"` } : data;
  },
  async put(name: string, body: string | Uint8Array, options?: { onlyIf?: Headers }) {
   if (name !== index) {
    return put(name, body, options);
   }
   if (++writes === 1) {
    await put(index, JSON.stringify([former, concurrent]));
    etag = "changed";
   }
   const match = options?.onlyIf?.get("If-Match");
   if (match && match !== `"${etag}"`) return null;
   await put(name, body);
   return { etag: "latest" };
  },
 };
 const response = await worker.fetch(request("/sign", { version }), { ...env, BUILDS: builds });
 expect(response.status).toBe(200);
 expect(writes).toBe(2);
 const entries = JSON.parse(new TextDecoder().decode(store.get(index)));
 expect(entries.map((entry: { version: string }) => entry.version)).toEqual([former.version, concurrent.version, version]);
});
