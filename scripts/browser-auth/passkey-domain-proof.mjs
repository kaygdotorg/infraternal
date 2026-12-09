/**
 * Real-browser proof for the shared passkey domain (D416 UI1, #580).
 *
 * What it shows, in one browser at a time, with that browser's own virtual authenticator:
 * 1. A passkey made on `https://a.example.test` for RP ID `example.test` signs in on
 *    `https://b.example.test` (the same credential, the same PRF output).
 * 2. A sibling host cannot claim another sibling (`b` may not use RP ID `a.example.test`).
 * 3. A public suffix is refused before any prompt (`x.github.io` may not use `github.io`):
 *    the browser's own suffix list is the authority (#580 Q-RP1 option a).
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
 *   node scripts/browser-auth/passkey-domain-proof.mjs chromium <chromium binary>
 *   node scripts/browser-auth/passkey-domain-proof.mjs firefox <geckodriver URL>
 *   node scripts/browser-auth/passkey-domain-proof.mjs safari <safaridriver URL> --hosts
 * Chromium needs `PROOF_PLAYWRIGHT` (path to playwright's index.mjs); Firefox needs NSS
 * `certutil` (`PROOF_CERTUTIL`). `--hosts` serves on
 * 127.0.0.1:443 directly (for Safari, which takes no proxy per session): the caller maps
 * the names in /etc/hosts and trusts the printed CA. Prints one JSON result line.
 *
 * `PROOF_CA_DIR=<folder>` keeps the CA in that folder (made on first use, mode 0700) instead
 * of a fresh one per run, so a host can trust it once, for example in the System keychain of
 * a Mac test VM for Safari. That CA may only sign the proof names (a critical name
 * constraint), so trusting it cannot vouch for any real site; each run still gets a new leaf.
 */
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/** Which browser to drive, its binary or WebDriver URL, and the optional `--hosts` flag. */
const [browserName, target, ...flags] = process.argv.slice(2);
if (!["chromium", "firefox", "safari"].includes(browserName) || !target) {
  throw new Error("usage: passkey-domain-proof.mjs chromium|firefox|safari <binary or driver URL> [--hosts]");
}
/** Serve on 127.0.0.1:443 directly instead of behind the CONNECT proxy (Safari). */
const directHosts = flags.includes("--hosts");
/** Every name the certificate covers and the proxy forwards; nothing else is reachable. */
const names = ["a.example.test", "b.example.test", "c.other.test", "x.github.io"];

/** Where the CA lives across runs (`PROOF_CA_DIR`), or `undefined` for a throwaway one. */
const fixedCaFolder = process.env.PROOF_CA_DIR;

/**
 * The CA (throwaway, or the fixed one in `PROOF_CA_DIR`) and a fresh leaf for every proof
 * name, made with the system openssl.
 */
function makeCertificates(folder) {
  const run = (...args) => execFileSync("openssl", args, { cwd: folder, stdio: "pipe" });
  const caFolder = fixedCaFolder ?? folder;
  const caPath = join(caFolder, "ca.pem");
  const caKey = join(caFolder, "ca.key");
  if (!existsSync(caPath)) {
    mkdirSync(caFolder, { recursive: true, mode: 0o700 });
    // The name constraint keeps a CA that a host trusts for good from vouching for anything else.
    const permitted = names.map((name) => `permitted;DNS:${name}`).join(",");
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", caKey, "-out", caPath, "-days", fixedCaFolder ? "825" : "2",
      "-subj", "/CN=passkey-domain-proof CA", "-addext", `nameConstraints=critical,${permitted}`);
  }
  writeFileSync(join(folder, "leaf.ext"),
    `subjectAltName=${names.map((name) => `DNS:${name}`).join(",")}\nextendedKeyUsage=serverAuth\n`);
  run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=a.example.test");
  run("x509", "-req", "-in", "leaf.csr", "-CA", caPath, "-CAkey", caKey,
    "-set_serial", `0x${randomBytes(16).toString("hex")}`, "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext");
  // Chromium's --ignore-certificate-errors-spki-list wants base64(SHA-256(SPKI DER)).
  const spki = execFileSync("sh", ["-c",
    "openssl x509 -in leaf.pem -pubkey -noout | openssl pkey -pubin -outform der"], { cwd: folder });
  return {
    key: readFileSync(join(folder, "leaf.key")),
    cert: readFileSync(join(folder, "leaf.pem")),
    caPath,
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
await new Promise((resolve) => https.listen(directHosts ? 443 : 0, "127.0.0.1", resolve));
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
  } else browser = await openWebDriver(target, { browserName: "safari", acceptInsecureCerts: true });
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
  await browser.open("https://x.github.io/");
  steps.publicSuffixRpId = await browser.call("proofCreate", "github.io");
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
    publicSuffixRefused: steps.publicSuffixRpId.ok === false,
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
