/**
 * Real-browser proof for the shared passkey domain (D416 UI1, #580).
 *
 * What it shows, in one browser at a time, with that browser's own virtual authenticator:
 * 1. A passkey made on `https://a.example.test` for RP ID `example.test` signs in on
 *    `https://b.example.test` (the same credential, the same PRF output).
 * 2. A sibling host cannot claim another sibling (`b` may not use RP ID `a.example.test`).
 * 3. A public suffix is refused before any prompt (`x.github.io` may not use `github.io`):
 *    the browser's own suffix list is the authority (#580 Q-RP1 option a). Not with
 *    `PROOF_CA_DIR` (see below).
 * 4. The alternative, WebAuthn Related Origin Requests: a passkey for `a.example.test` used on
 *    `https://c.other.test`, listed in `https://a.example.test/.well-known/webauthn`, plus
 *    what `PublicKeyCredential.getClientCapabilities()` reports.
 *
 * How: one HTTPS server with a throwaway CA answers every name. Browsers reach it through a
 * local CONNECT proxy that sends `<name>:443` to it, so origins carry no port and the
 * well-known file sits where browsers fetch it. Nothing here is a real credential; the CA and
 * keys live in a fresh temporary folder and are deleted at exit.
 *
 * Firefox's virtual soft token returns the same PRF output for every credential, so the PRF
 * comparison only means something in Chromium.
 *
 * Use:
 *   node scripts/browser-auth/passkey-domain-proof.mjs check-ca
 *   node scripts/browser-auth/passkey-domain-proof.mjs chromium <chromium binary>
 *   node scripts/browser-auth/passkey-domain-proof.mjs firefox <geckodriver URL>
 *   node scripts/browser-auth/passkey-domain-proof.mjs safari <safaridriver URL> --hosts
 * Chromium needs `PROOF_PLAYWRIGHT` (path to playwright's index.mjs); Firefox needs NSS
 * `certutil` (`PROOF_CERTUTIL`). `--hosts` serves on port 443 directly (for Safari, which
 * takes no proxy per session) and answers only connections from this host: the caller maps
 * the names to 127.0.0.1 in /etc/hosts and trusts the chain's root. Prints one JSON result line.
 *
 * `PROOF_CA_DIR=<folder>` keeps the chain in that folder instead of a fresh one per run, so a
 * host can trust its root once (for Safari on a Mac test VM). The chain is a root whose key is
 * deleted right after it signs one intermediate; the intermediate may only issue TLS server
 * certificates for the three `.test` names (see `makeChain`). The public-suffix step needs
 * the real name `x.github.io`, so that chain never covers it and the step is skipped: it runs
 * in Chromium and Firefox, whose trust in the throwaway chain lasts one run. Each run still
 * signs a fresh two-day leaf. `check-ca` proves the chain refuses IP, email, client-only and
 * real-domain leaves (with `openssl verify`, and on macOS with `security verify-cert`).
 */
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Where the CA chain lives across runs (`PROOF_CA_DIR`), or `undefined` for a throwaway one. */
const fixedCaFolder = process.env.PROOF_CA_DIR;
/** The reserved `.test` names every chain covers and the proxy forwards. */
const testNames = ["a.example.test", "b.example.test", "c.other.test"];
/**
 * A real host under a public suffix, for the "public suffix refused" step only. It is a real
 * public name, so a chain that a host trusts for good never covers it: with `PROOF_CA_DIR`
 * the step is skipped, which keeps it a Chromium and Firefox step (their trust lasts one run).
 */
const publicSuffixName = "x.github.io";
/** Every name this run serves: the test names, plus the public-suffix host with a throwaway chain. */
const names = fixedCaFolder ? testNames : [...testNames, publicSuffixName];

/**
 * Run the system openssl in `cwd` (OpenSSL on Linux, LibreSSL on macOS; both accept these
 * flags). Every signature names SHA-256: LibreSSL's `x509 -req` otherwise signs with SHA-1,
 * which macOS refuses for TLS.
 */
function openssl(cwd, ...args) {
  return execFileSync("openssl", args, { cwd, stdio: "pipe" });
}

/**
 * `req` flags for a new P-256 key in `cwd`. The curve comes from a parameter file so the key
 * names its curve by OID: LibreSSL's `-pkeyopt ec_paramgen_curve` writes explicit curve
 * parameters, which macOS rejects as a broken key.
 */
function newP256Key(cwd) {
  const params = join(cwd, "p256.pem");
  if (!existsSync(params)) openssl(cwd, "ecparam", "-name", "prime256v1", "-out", params);
  return ["-newkey", `ec:${params}`, "-nodes"];
}

/**
 * Make the two-tier chain in `caFolder` for `permitted` DNS names.
 *
 * The root (`root.pem`) is the only thing a host trusts. It signs one intermediate (`ca.pem`,
 * key `ca.key`) and its own key is deleted at once, so no second intermediate can ever exist.
 * The intermediate carries every limit, because validators must enforce constraints on a
 * non-anchor certificate while RFC 5280 6.1 lets them skip those of a trust anchor:
 * `pathlen:0` (no further CAs), `keyCertSign` only, server authentication only, DNS names
 * only under `permitted`, every IPv4 and IPv6 address excluded, and email addresses only at
 * the reserved `invalid` domain (a permitted DNS subtree alone leaves the other name forms
 * open).
 */
function makeChain(caFolder, permitted, days) {
  mkdirSync(caFolder, { recursive: true, mode: 0o700 });
  chmodSync(caFolder, 0o700);
  const curve = newP256Key(caFolder);
  // The try starts before the root key exists: whatever step fails after `openssl req` may
  // have written it, and no exit path may leave it on disk.
  try {
    openssl(caFolder, "req", "-x509", "-sha256", ...curve, "-keyout", "root.key", "-out", "root.pem", "-days", days,
      "-subj", "/CN=passkey-domain-proof root",
      "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1", "-addext", "keyUsage=critical,keyCertSign",
      // LibreSSL (macOS) adds no key identifier by itself; the intermediate's authority key id needs it.
      "-addext", "subjectKeyIdentifier=hash");
    writeFileSync(join(caFolder, "ca.ext"), [
      "basicConstraints=critical,CA:TRUE,pathlen:0",
      "keyUsage=critical,keyCertSign",
      "extendedKeyUsage=serverAuth",
      `nameConstraints=critical,${permitted.map((name) => `permitted;DNS:${name}`).join(",")},` +
        // No wildcard excludes every mailbox (`excluded;email:.` matches only domains ending in
        // a dot), so email is permitted only at the reserved `invalid` domain (RFC 6761).
        "excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0,permitted;email:invalid,permitted;email:.invalid",
      "subjectKeyIdentifier=hash",
      "authorityKeyIdentifier=keyid:always",
    ].join("\n") + "\n");
    openssl(caFolder, "req", ...curve, "-keyout", "ca.key", "-out", "ca.csr", "-subj", "/CN=passkey-domain-proof issuer");
    chmodSync(join(caFolder, "ca.key"), 0o600);
    openssl(caFolder, "x509", "-req", "-sha256", "-in", "ca.csr", "-CA", "root.pem", "-CAkey", "root.key",
      "-set_serial", `0x${randomBytes(16).toString("hex")}`, "-days", days, "-extfile", "ca.ext", "-out", "ca.pem");
  } finally {
    rmSync(join(caFolder, "root.key"), { force: true });
    rmSync(join(caFolder, "ca.csr"), { force: true });
    rmSync(join(caFolder, "ca.ext"), { force: true });
  }
}

/** The chain in `caFolder`: all three files, or none (then it is made). Anything else is refused. */
function chainIn(caFolder, permitted, days) {
  const files = ["root.pem", "ca.pem", "ca.key"].map((file) => join(caFolder, file));
  const present = files.filter((file) => existsSync(file));
  if (present.length === 0) makeChain(caFolder, permitted, days);
  else if (present.length !== files.length) {
    throw new Error(`${caFolder} holds only ${present.join(", ")}; it needs root.pem, ca.pem and ca.key, or nothing`);
  }
  chmodSync(caFolder, 0o700);
  chmodSync(files[2], 0o600);
  const [root, ca, key] = files;
  return { root, ca, key };
}

/**
 * Sign a two-day certificate in `folder` named `name` with `san` and `eku`, issued by
 * `chain.ca` with `chain.key`. `extra` adds extension lines (`check-ca` uses it to try a
 * subordinate CA).
 */
function signLeaf(folder, name, chain, san, eku = "serverAuth", extra = []) {
  writeFileSync(join(folder, `${name}.ext`), [`subjectAltName=${san}`, `extendedKeyUsage=${eku}`, ...extra].join("\n") + "\n");
  openssl(folder, "req", ...newP256Key(folder),
    "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", "/CN=a.example.test");
  openssl(folder, "x509", "-req", "-sha256", "-in", `${name}.csr`, "-CA", chain.ca, "-CAkey", chain.key,
    "-set_serial", `0x${randomBytes(16).toString("hex")}`, "-out", `${name}.pem`, "-days", "2", "-extfile", `${name}.ext`);
  return join(folder, `${name}.pem`);
}

/**
 * `check-ca`: prove the chain refuses what it must. Signs, from a fresh chain made exactly as
 * the fixed one is, a good leaf and leaves it must not vouch for (IPv4 and IPv6 addresses, an
 * email address on a TLS leaf and on a mail and code-signing one, a client-only leaf, a real
 * domain, and a leaf under a subordinate CA the intermediate tried to make), then asks
 * `openssl verify` and, on macOS, `security verify-cert` with the root as an anchor for that
 * one call only (no keychain is changed). Prints one JSON line; exits 1 if any answer is wrong.
 */
function checkChain() {
  const scratch = mkdtempSync(join(tmpdir(), "pkd-check-"));
  const results = [];
  try {
    const chain = chainIn(join(scratch, "ca"), testNames, "2");
    const cases = [
      { leaf: "good", san: "DNS:a.example.test", host: "a.example.test", want: true },
      { leaf: "ip", san: "DNS:a.example.test,IP:1.1.1.1", host: "1.1.1.1", ip: true, want: false },
      { leaf: "ipv6", san: "DNS:a.example.test,IP:2606:4700::1111", host: "2606:4700::1111", ip: true, want: false },
      { leaf: "email-tls", san: "DNS:a.example.test,email:someone@example.com", host: "a.example.test", want: false },
      { leaf: "email", san: "DNS:a.example.test,email:someone@example.com", eku: "codeSigning,emailProtection", want: false },
      { leaf: "client-only", san: "DNS:a.example.test", eku: "clientAuth", host: "a.example.test", want: false },
      { leaf: "real-domain", san: "DNS:github.com", host: "github.com", want: false },
      { leaf: "under-sub-ca", san: "DNS:a.example.test", host: "a.example.test", sub: true, want: false },
    ];
    // What a stolen intermediate key could try: a CA of its own (refused by `pathlen:0`).
    const sub = signLeaf(scratch, "sub", chain, "DNS:a.example.test", "serverAuth",
      ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,digitalSignature"]);
    const subChain = { ca: sub, key: join(scratch, "sub.key") };
    for (const item of cases) {
      const leaf = signLeaf(scratch, item.leaf, item.sub ? subChain : chain, item.san, item.eku);
      const untrusted = item.sub ? join(scratch, "untrusted.pem") : chain.ca;
      if (item.sub) writeFileSync(untrusted, Buffer.concat([readFileSync(sub), readFileSync(chain.ca)]));
      const target = item.ip ? ["-verify_ip", item.host] : item.host ? ["-verify_hostname", item.host] : [];
      const answer = (command, args) => {
        try {
          return { ok: true, out: execFileSync(command, args, { stdio: "pipe" }).toString().trim() };
        } catch (error) {
          return { ok: false, out: `${error.stdout ?? ""}${error.stderr ?? ""}`.trim() };
        }
      };
      const row = { ...item };
      if (process.platform === "darwin") {
        // LibreSSL's `verify` has no host or IP check, so on macOS the system's own answer counts.
        row.secTrust = answer("security", ["verify-cert", "-c", leaf, ...(item.sub ? ["-c", sub] : []), "-c", chain.ca,
          "-r", chain.root, "-p", "ssl",
          ...(item.host ? ["-s", item.host] : []), "-L", "-n", "-v"]);
      } else {
        row.openssl = answer("openssl",
          ["verify", "-x509_strict", "-purpose", "sslserver", ...target, "-CAfile", chain.root, "-untrusted", untrusted, leaf]);
      }
      row.right = (row.openssl ?? row.secTrust).ok === item.want;
      results.push(row);
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
  console.log(JSON.stringify({ check: "ca", platform: process.platform, results }));
  process.exit(results.every((row) => row.right) ? 0 : 1);
}

if (process.argv[2] === "check-ca") checkChain();

/** Which browser to drive, its binary or WebDriver URL, and the optional `--hosts` flag. */
const [browserName, target, ...flags] = process.argv.slice(2);
if (!["chromium", "firefox", "safari"].includes(browserName) || !target) {
  throw new Error("usage: passkey-domain-proof.mjs check-ca | chromium|firefox|safari <binary or driver URL> [--hosts]");
}
/** Serve on 127.0.0.1:443 directly instead of behind the CONNECT proxy (Safari). */
const directHosts = flags.includes("--hosts");

/**
 * The chain (throwaway, or the fixed one in `PROOF_CA_DIR`) and a fresh leaf for every name
 * this run serves. The server sends the leaf with the intermediate; browsers trust the root.
 */
function makeCertificates(folder) {
  const chain = chainIn(fixedCaFolder ?? join(folder, "ca"), names, fixedCaFolder ? "825" : "2");
  const leaf = signLeaf(folder, "leaf", chain, names.map((name) => `DNS:${name}`).join(","));
  // Chromium's --ignore-certificate-errors-spki-list wants base64(SHA-256(SPKI DER)).
  const spki = execFileSync("sh", ["-c",
    "openssl x509 -in leaf.pem -pubkey -noout | openssl pkey -pubin -outform der"], { cwd: folder });
  return {
    key: readFileSync(join(folder, "leaf.key")),
    cert: Buffer.concat([readFileSync(leaf), readFileSync(chain.ca)]),
    caPath: chain.root,
    spki: createHash("sha256").update(spki).digest("base64"),
  };
}

/** The test page: small helpers the driver calls, each answering plain JSON. */
const page = `<!doctype html><meta charset="utf-8"><title>passkey domain proof</title>
<body style="font: 14px monospace; padding: 16px"><h3>passkey domain proof</h3></body>
<script>
const b64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
const salt = new Uint8Array(32).fill(7);
// Each step also prints its outcome on the page, so a screenshot is a readable receipt.
async function step(work, label) {
  const started = performance.now();
  let result;
  try { result = { ok: true, ...(await work()) }; }
  catch (error) { result = { ok: false, error: error.name + ": " + error.message }; }
  result.ms = Math.round(performance.now() - started);
  const line = document.createElement("pre");
  line.textContent = location.origin + "  " + label + "  " + (result.ok ? "OK" : "REFUSED " + result.error)
    + (result.prf ? "  prf " + result.prf.slice(0, 16) : "") + (result.id ? "  id " + result.id.slice(0, 12) : "");
  document.body.append(line);
  return result;
}
window.proofCreate = (rpId) => step(async () => {
  const credential = await navigator.credentials.create({ publicKey: {
    rp: { id: rpId, name: "proof" },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "proof", displayName: "proof" },
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    extensions: { prf: {} },
  } });
  return { id: b64(credential.rawId), prfEnabled: credential.getClientExtensionResults().prf?.enabled ?? null };
}, "create rp.id=" + rpId);
window.proofGet = (rpId) => step(async () => {
  const assertion = await navigator.credentials.get({ publicKey: {
    rpId, challenge: crypto.getRandomValues(new Uint8Array(32)), userVerification: "required",
    extensions: { prf: { eval: { first: salt } } },
  } });
  const client = JSON.parse(new TextDecoder().decode(assertion.response.clientDataJSON));
  const first = assertion.getClientExtensionResults().prf?.results?.first;
  return { id: b64(assertion.rawId), origin: client.origin,
    rpIdHash: hex(assertion.response.authenticatorData.slice(0, 32)), prf: first ? hex(first) : null };
}, "get rpId=" + rpId);
window.proofCapabilities = () => step(async () => ({
  capabilities: typeof PublicKeyCredential.getClientCapabilities === "function"
    ? await PublicKeyCredential.getClientCapabilities() : "getClientCapabilities missing",
}), "capabilities");
</script>`;

/** Private scratch folder for the CA, keys and Firefox profile; deleted at exit. */
const folder = mkdtempSync(join(tmpdir(), "pkd-"));
/** The leaf key and certificate, the CA path and the leaf SPKI hash for Chromium. */
const tls = makeCertificates(folder);
/** Every request the HTTPS server answered, in order, as `host/path` (part of the result). */
const served = [];
/** The one HTTPS server behind every proof name; serves the page and `a`'s well-known file. */
const https = createHttpsServer({ key: tls.key, cert: tls.cert }, (request, response) => {
  const host = (request.headers.host ?? "").split(":")[0];
  served.push(`${host}${request.url}`);
  if (request.url === "/.well-known/webauthn" && host === "a.example.test") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ origins: ["https://c.other.test"] }));
    return;
  }
  response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  response.end(page);
});
// macOS lets a process without root bind a port below 1024 only on the wildcard address
// (127.0.0.1:443 is EACCES), so `--hosts` listens on every IPv4 interface and drops, before
// any TLS, each connection that does not come from this host.
if (directHosts) {
  https.on("connection", (socket) => {
    if (socket.remoteAddress !== "127.0.0.1") socket.destroy();
  });
}
await new Promise((resolve) => https.listen(directHosts ? 443 : 0, directHosts ? "0.0.0.0" : "127.0.0.1", resolve));
/** The HTTPS server's ephemeral port, the proxy's only upstream. */
const httpsPort = https.address().port;

/** CONNECT proxy: proof names on 443 go to the HTTPS server; anything else gets 403. */
const proxy = createHttpServer((_, response) => { response.writeHead(405); response.end(); });
proxy.on("connect", (request, client, head) => {
  const [host, port] = request.url.split(":");
  if (!names.includes(host) || port !== "443") {
    client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    return;
  }
  const upstream = connect(httpsPort, "127.0.0.1", () => {
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on("error", () => client.destroy());
  client.on("error", () => upstream.destroy());
});
await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
/** The proxy's ephemeral port, handed to each browser's proxy settings. */
const proxyPort = proxy.address().port;

/** One browser behind a small common interface: open a URL, run a page helper. */
async function openChromium(binary) {
  const { chromium } = await import(process.env.PROOF_PLAYWRIGHT);
  const browser = await chromium.launch({ executablePath: binary, headless: true, args: [
    `--proxy-server=http://127.0.0.1:${proxyPort}`,
    `--ignore-certificate-errors-spki-list=${tls.spki}`,
  ] });
  const tab = await browser.newPage();
  const cdp = await tab.context().newCDPSession(tab);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  return {
    version: browser.version(),
    open: (url) => tab.goto(url),
    call: (helper, arg) => tab.evaluate(([name, value]) => window[name](value), [helper, arg]),
    shot: (path) => tab.screenshot({ path }),
    close: () => browser.close(),
  };
}

/** WebDriver classic with the WebAuthn extension (geckodriver and safaridriver). */
async function openWebDriver(driver, capabilities) {
  const send = async (method, path, body) => {
    const response = await fetch(`${driver}${path}`, { method,
      headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    const json = await response.json();
    if (!response.ok) throw new Error(`${method} ${path}: ${JSON.stringify(json.value)}`);
    return json.value;
  };
  const session = await send("POST", "/session", { capabilities: { alwaysMatch: capabilities } });
  const id = session.sessionId;
  let authenticator = "none";
  try {
    authenticator = await send("POST", `/session/${id}/webauthn/authenticator`, {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserConsenting: true, isUserVerified: true, extensions: ["prf"],
    });
  } catch (error) {
    authenticator = `refused: ${error.message}`;
  }
  return {
    version: `${session.capabilities.browserName} ${session.capabilities.browserVersion}`,
    authenticator,
    open: (url) => send("POST", `/session/${id}/url`, { url }),
    call: (helper, arg) => send("POST", `/session/${id}/execute/async`, {
      script: "const done = arguments[arguments.length - 1]; window[arguments[0]](arguments[1]).then(done);",
      args: [helper, arg] }),
    shot: async (path) => writeFileSync(path, Buffer.from(await send("GET", `/session/${id}/screenshot`), "base64")),
    close: () => send("DELETE", `/session/${id}`),
  };
}

/** The JSON line this run prints: steps, verdict, browser version and requests served. */
const result = { browser: browserName, steps: {}, served };
/** The open browser, closed in `finally` whatever happened. */
let browser;
try {
  if (browserName === "chromium") browser = await openChromium(target);
  else if (browserName === "firefox") {
    // Firefox refuses WebAuthn on a certificate override ("The operation is insecure"), so a
    // fresh profile trusts the throwaway CA instead. Needs NSS `certutil` (PROOF_CERTUTIL).
    const profile = join(folder, "firefox-profile");
    const certutil = process.env.PROOF_CERTUTIL ?? "certutil";
    execFileSync("mkdir", ["-p", profile]);
    execFileSync(certutil, ["-N", "-d", `sql:${profile}`, "--empty-password"]);
    execFileSync(certutil, ["-A", "-d", `sql:${profile}`, "-n", "passkey-domain-proof", "-t", "C,,", "-i", tls.caPath]);
    browser = await openWebDriver(target, { browserName: "firefox",
      "moz:firefoxOptions": { args: ["-headless", "-profile", profile], prefs: {
        "network.proxy.type": 1, "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": proxyPort,
        "network.proxy.no_proxies_on": "", "network.proxy.allow_hijacking_localhost": true,
        "security.webauth.webauthn_enable_softtoken": true, "security.webauth.webauthn_enable_usbtoken": false,
      } } });
  } else {
    // With the fixed chain the proof must exercise the system's trust in its root, so no
    // certificate errors are waved through.
    browser = await openWebDriver(target, { browserName: "safari", acceptInsecureCerts: !fixedCaFolder });
  }
  result.version = browser.version;
  if (browser.authenticator) result.authenticator = browser.authenticator;
  const steps = result.steps;
  await browser.open("https://a.example.test/");
  steps.capabilitiesOnA = await browser.call("proofCapabilities");
  steps.createSharedOnA = await browser.call("proofCreate", "example.test");
  steps.getSharedOnA = await browser.call("proofGet", "example.test");
  steps.createHostOnA = await browser.call("proofCreate", "a.example.test");
  await browser.open("https://b.example.test/");
  steps.getSharedOnB = await browser.call("proofGet", "example.test");
  steps.siblingRpIdOnB = await browser.call("proofCreate", "a.example.test");
  await browser.shot(join(process.env.PROOF_EVIDENCE ?? folder, `${browserName}-b.png`));
  if (names.includes(publicSuffixName)) {
    await browser.open(`https://${publicSuffixName}/`);
    steps.publicSuffixRpId = await browser.call("proofCreate", "github.io");
  } else {
    steps.publicSuffixRpId = { skipped: `${publicSuffixName} is a real name, outside the fixed chain (PROOF_CA_DIR)` };
  }
  await browser.open("https://c.other.test/");
  steps.relatedOriginGetOnC = await browser.call("proofGet", "a.example.test");
  await browser.shot(join(process.env.PROOF_EVIDENCE ?? folder, `${browserName}-c.png`));
  const a = steps.getSharedOnA;
  const b = steps.getSharedOnB;
  const shared = createHash("sha256").update("example.test").digest("hex");
  result.verdict = {
    sharedPasskeyWorksOnB: Boolean(a.ok && b.ok && a.id === b.id && b.id === steps.createSharedOnA.id
      && b.rpIdHash === shared && b.origin === "https://b.example.test"),
    samePrfOnAAndB: Boolean(a.prf && a.prf === b.prf),
    siblingRefused: steps.siblingRpIdOnB.ok === false,
    publicSuffixRefused: steps.publicSuffixRpId.skipped ? null : steps.publicSuffixRpId.ok === false,
    relatedOriginsWork: steps.relatedOriginGetOnC.ok === true,
  };
} catch (error) {
  result.error = String(error?.stack ?? error);
} finally {
  await browser?.close().catch(() => {});
  https.close();
  proxy.close();
  rmSync(folder, { recursive: true, force: true });
}
// A fresh random marker so two runs' lines are never confused in a shared log.
console.log(JSON.stringify({ run: randomBytes(4).toString("hex"), ...result }));
