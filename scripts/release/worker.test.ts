/** Tests the owner-authored channel Worker with an in-memory bucket and ephemeral in-memory signing key [224,226]. */
import { expect, spyOn, test } from "bun:test";
import worker from "../../apps/release-signer/src/index.js";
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
function object(bytes: Uint8Array) { return { arrayBuffer:async()=>bytes.buffer,text:async()=>new TextDecoder().decode(bytes) }; }
/** Builds the in-memory release bucket and signing key used by these tests. */
async function fixture(version: string) {
 const pair=await crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
 const raw=new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));
 const der=new Uint8Array(await crypto.subtle.exportKey("pkcs8",pair.privateKey));
 const blob=new Uint8Array(51); blob.set([0,0,0,11]);blob.set(enc.encode("ssh-ed25519"),4);blob.set([0,0,0,32],15);blob.set(raw,19);
 const store=new Map<string,Uint8Array>([[`releases/${version}/VERSION`,enc.encode(version+"\n")],[`releases/${version}/infraternal`,enc.encode("fixture")]]);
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
 const env={ CALLER_TOKEN:"fixture",SIGNING_KEY:`-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64")}\n-----END PRIVATE KEY-----`,PUBLIC_KEY:`ssh-ed25519 ${Buffer.from(blob).toString("base64")}`,
 BUILDS:{head:async(name:string)=>store.has(name),get:async(name:string)=>store.has(name)?object(store.get(name)!):null,list:async({prefix}:{prefix:string})=>({objects:[...store.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false}),put:async(name:string,body:string)=>{store.set(name,enc.encode(body));}} };
 for (const name of licenseNotices) store.set("releases/" + version + "/" + name,enc.encode("license fixture: " + name));
 return {env,store};
}
for(const [version,channel] of [["0.1.0","stable"],["edge-20261011T071500Z","edge"]]) {
 test(`signs ${channel} and writes its channel pointer`,async()=>{
  const {env,store}=await fixture(version);
  const response=await worker.fetch(new Request("http://127.0.0.1/sign",{method:"POST",headers:{authorization:"Bearer fixture"},body:JSON.stringify({version})}),env);
  expect(response.status).toBe(200);
  const entry=await response.json();expect(entry.channel).toBe(channel);expect(entry.version).toBe(version);
  const pointer=JSON.parse(new TextDecoder().decode(store.get(`releases/channels/${channel}.json`)));
  expect(pointer).toEqual(entry);
  expect(store.has(`releases/${version}/SHA256SUMS.sig`)).toBe(true);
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
  store.set(pointer, enc.encode("previous release"));
  if (missing) store.delete(`releases/${version}/infraternal-macos-arm64.zip`);
  else store.set(`releases/${version}/MACOS-BUILD`, enc.encode("notarization Invalid\n"));
  const response = await worker.fetch(new Request("http://127.0.0.1/sign", {
   method: "POST", headers: { authorization: "Bearer fixture" }, body: JSON.stringify({ version }),
  }), env);
  expect(response.status).toBe(409);
  expect(store.has(`releases/${version}/SHA256SUMS.sig`)).toBe(false);
  expect(new TextDecoder().decode(store.get(pointer))).toBe("previous release");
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
  async put(name: string, body: string, options?: { onlyIf?: Headers }) {
   if (name !== index) {
    await put(name, body);
    return { etag: "other" };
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
