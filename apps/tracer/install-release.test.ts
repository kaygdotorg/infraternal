// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for release channel pointer resolution and OpenSSH `SSHSIG` Ed25519 verification (#211, D184, D224, D226).
 *
 * Covers default-stable channel selection, explicit `?channel=edge`, real `release/allowed_signers` parsing,
 * verified pointer resolution, empty-channel handling with no fallback to edge, cross-channel refusal,
 * tampered signature / untrusted key / wrong namespace refusal, and tampered `VERSION` / manifest refusal.
 */
import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  buildInstallCommand,
  CURL_HTTPS,
  curlHttps,
  DEFAULT_SITE_ORIGIN,
  installCommandFor,
  JOIN_HINTS,
  normalizeServerOrigin,
  parseAllowedSigners,
  parseChannelPointer,
  parseInstallWizardQuery,
  RELEASE_SIGNER_NAMESPACE,
  RELEASE_SIGNER_PRINCIPAL,
  resolveChannelRelease,
  selectChannel,
  shellQuoteArg,
  versionChannel,
} from "./install-release";

/** Shared UTF-8 encoder for test fixtures. */
const enc = new TextEncoder();

/** Encodes a big-endian 32-bit unsigned integer for OpenSSH wire framing. */
const u32 = (n: number): Uint8Array => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);

/** Concatenates byte slices into one buffer. */
function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** Encodes a length-prefixed OpenSSH wire string. */
const sshStr = (bytes: Uint8Array): Uint8Array => concat(u32(bytes.byteLength), bytes);

/** Lowercase hex digest of `bytes` using SHA-256. */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes.slice()));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Base64-encodes `bytes`. */
const toBase64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

/** Ephemeral Ed25519 signing keypair formatted as an OpenSSH `allowed_signers` entry and signer helper. */
interface TestSigner {
  allowedSigners: string;
  pubBlob: Uint8Array;
  sign(message: Uint8Array, namespace?: string, hashAlg?: "sha512" | "sha256"): Promise<string>;
}

/** Generates an ephemeral Ed25519 keypair and `SSHSIG` signer matching `apps/release-signer/src/index.js`. */
async function createTestSigner(): Promise<TestSigner> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pubBlob = concat(sshStr(enc.encode("ssh-ed25519")), sshStr(rawPub));
  const allowedSigners = `${RELEASE_SIGNER_PRINCIPAL} namespaces="${RELEASE_SIGNER_NAMESPACE}" ssh-ed25519 ${toBase64(pubBlob)} test-key\n`;

  return {
    allowedSigners,
    pubBlob,
    async sign(
      message: Uint8Array,
      namespace = RELEASE_SIGNER_NAMESPACE,
      hashAlg: "sha512" | "sha256" = "sha512",
    ): Promise<string> {
      const digestName = hashAlg === "sha512" ? "SHA-512" : "SHA-256";
      const hash = new Uint8Array(await crypto.subtle.digest(digestName, message.slice()));
      const signed = concat(
        enc.encode("SSHSIG"),
        sshStr(enc.encode(namespace)),
        sshStr(new Uint8Array(0)),
        sshStr(enc.encode(hashAlg)),
        sshStr(hash),
      );
      const rawSig = new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, signed.slice()));
      const sigBlob = concat(sshStr(enc.encode("ssh-ed25519")), sshStr(rawSig));
      const armorBody = concat(
        enc.encode("SSHSIG"),
        u32(1),
        sshStr(pubBlob),
        sshStr(enc.encode(namespace)),
        sshStr(new Uint8Array(0)),
        sshStr(enc.encode(hashAlg)),
        sshStr(sigBlob),
      );
      const b64 = toBase64(armorBody).replace(/(.{70})/g, "$1\n").replace(/\n$/, "");
      return `-----BEGIN SSH SIGNATURE-----\n${b64}\n-----END SSH SIGNATURE-----\n`;
    },
  };
}

/**
 * Builds a complete in-memory release fixture signed by `signer`: its SHA256SUMS lists VERSION, the server program and
 * the web archive, the three files a server install needs. `withWeb = false` leaves the web archive out of the list.
 */
async function signedReleaseFiles(
  signer: TestSigner,
  version: string,
  channel: "stable" | "edge",
  binaryText = "fake-server-binary",
  withWeb = true,
): Promise<Map<string, string>> {
  const versionText = `${version}\n`;
  const web = withWeb ? `${await sha256Hex(enc.encode("fake-web-archive"))}  infraternal-web.tar\n` : "";
  const sumsText = `${await sha256Hex(enc.encode(versionText))}  VERSION\n${await sha256Hex(enc.encode(binaryText))}  infraternal\n${web}`;
  const sigText = await signer.sign(enc.encode(sumsText));
  const pointer = JSON.stringify({ version, channel, files: ["VERSION", "infraternal"] });
  return new Map<string, string>([
    [`/releases/channels/${channel}.json`, pointer],
    [`/releases/${version}/SHA256SUMS`, sumsText],
    [`/releases/${version}/SHA256SUMS.sig`, sigText],
    [`/releases/${version}/VERSION`, versionText],
  ]);
}

/** Creates a mock `fetch` serving `files` by URL pathname and recording requested paths. */
function mockFetch(files: Map<string, string>): { fetchFn: typeof fetch; requested: string[] } {
  const requested: string[] = [];
  const fetchFn = (async (input: RequestInfo | URL): Promise<Response> => {
    const pathname = new URL(String(input)).pathname;
    requested.push(pathname);
    const body = files.get(pathname);
    if (body === undefined) return new Response("not found", { status: 404 });
    return new Response(body, { status: 200 });
  }) as typeof fetch;
  return { fetchFn, requested };
}

test("channel selection defaults to stable and only opts into edge when explicitly asked", () => {
  expect(selectChannel("")).toBe("stable");
  expect(selectChannel("?channel=stable")).toBe("stable");
  expect(selectChannel("?channel=beta")).toBe("stable");
  expect(selectChannel("?foo=edge")).toBe("stable");
  expect(selectChannel("?channel=edge")).toBe("edge");
  expect(installCommandFor(DEFAULT_SITE_ORIGIN, "stable")).toBe(`${CURL_HTTPS} https://infraternal.com/install.sh | sh`);
  expect(installCommandFor(DEFAULT_SITE_ORIGIN, "edge")).toBe(
    `${CURL_HTTPS} https://infraternal.com/install.sh | sh -s -- --channel edge`,
  );
});

/**
 * The download words every printed install line starts with, pinned in full (#1080). Every other test names
 * `CURL_HTTPS`, so this is the one place a dropped or changed flag shows; the redirect itself is exercised with the
 * real `curl` in install-curl.test.ts.
 */
test("printed install downloads force HTTPS, on redirects too, and TLS 1.2 or newer", () => {
  expect(CURL_HTTPS).toBe("curl -qfsSL --proto '=https' --proto-redir '=https' --tlsv1.2");
});

test("release/allowed_signers parses both production Ed25519 trust anchors", async () => {
  const text = await readFile(resolve(import.meta.dirname, "../../release/allowed_signers"), "utf8");
  const keys = parseAllowedSigners(text);
  expect(keys.length).toBe(2);
  for (const key of keys) expect(key.byteLength).toBe(51);
});

test("version classification and pointer grammar match the updater", () => {
  expect(versionChannel("0.10.2")).toBe("stable");
  expect(versionChannel("edge-20261125T050000Z")).toBe("edge");
  expect(versionChannel("latest")).toBeNull();
  expect(() => parseChannelPointer(enc.encode('{"version":"0.1.0","extra":1}'), "stable")).toThrow(/invalid release pointer/);
  expect(() => parseChannelPointer(enc.encode('{"version":"edge-20261125T050000Z"}'), "stable")).toThrow(/another channel/);
  expect(() => parseChannelPointer(enc.encode('{"version":"0.1.0"}'), "edge")).toThrow(/another channel/);
});

test("resolves and verifies a signed stable channel pointer", async () => {
  const signer = await createTestSigner();
  const files = await signedReleaseFiles(signer, "1.2.3", "stable");
  const { fetchFn, requested } = mockFetch(files);

  const resolved = await resolveChannelRelease({
    channel: "stable",
    allowedSigners: signer.allowedSigners,
    fetchFn,
  });

  expect(resolved.state).toBe("verified");
  if (resolved.state !== "verified") return;
  expect(resolved.version).toBe("1.2.3");
  expect(resolved.binaryUrl).toBe("https://infraternal.com/releases/1.2.3/infraternal");
  expect(resolved.sumsUrl).toBe("https://infraternal.com/releases/1.2.3/SHA256SUMS");
  expect(resolved.signatureUrl).toBe("https://infraternal.com/releases/1.2.3/SHA256SUMS.sig");
  // All six files of a by-hand install come from the same release folder (#1055).
  expect(resolved.webUrl).toBe("https://infraternal.com/releases/1.2.3/infraternal-web.tar");
  expect(resolved.versionUrl).toBe("https://infraternal.com/releases/1.2.3/VERSION");
  expect(resolved.compositeSignatureUrl).toBe("https://infraternal.com/releases/1.2.3/SHA256SUMS.csig");
  expect(requested).not.toContain("/releases/channels/edge.json");
});

test("resolves and verifies a signed edge channel pointer when explicitly requested", async () => {
  const signer = await createTestSigner();
  const version = "edge-20261125T050000Z";
  const files = await signedReleaseFiles(signer, version, "edge");
  const { fetchFn } = mockFetch(files);

  const resolved = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: signer.allowedSigners,
    fetchFn,
  });

  expect(resolved.state).toBe("verified");
  if (resolved.state !== "verified") return;
  expect(resolved.version).toBe(version);
  expect(resolved.binaryUrl).toBe(`https://infraternal.com/releases/${version}/infraternal`);
});

test("empty stable channel reports empty and never falls back to edge", async () => {
  const signer = await createTestSigner();
  const files = await signedReleaseFiles(signer, "edge-20261125T050000Z", "edge");
  const { fetchFn, requested } = mockFetch(files);

  const resolved = await resolveChannelRelease({
    channel: "stable",
    allowedSigners: signer.allowedSigners,
    fetchFn,
  });

  expect(resolved).toEqual({
    state: "empty",
    channel: "stable",
    message: "No stable release is published yet.",
  });
  expect(requested).toEqual(["/releases/channels/stable.json"]);
});

test("refuses a tampered signature, untrusted signing key, and wrong namespace", async () => {
  const trusted = await createTestSigner();
  const untrusted = await createTestSigner();
  const version = "edge-20261125T050000Z";

  // 1. Tampered SHA256SUMS after signing (invalid Ed25519 signature).
  const tamperedFiles = await signedReleaseFiles(trusted, version, "edge");
  tamperedFiles.set(
    `/releases/${version}/SHA256SUMS`,
    tamperedFiles.get(`/releases/${version}/SHA256SUMS`)!.replace("infraternal", "infraternal-tampered"),
  );
  const tampered = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(tamperedFiles).fetchFn,
  });
  expect(tampered.state).toBe("refused");

  // 2. Signed by an untrusted key.
  const wrongKeyFiles = await signedReleaseFiles(untrusted, version, "edge");
  const wrongKey = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(wrongKeyFiles).fetchFn,
  });
  expect(wrongKey.state).toBe("refused");

  // 3. Signed by the trusted key under the wrong SSHSIG namespace.
  const wrongNsFiles = await signedReleaseFiles(trusted, version, "edge");
  const sums = enc.encode(wrongNsFiles.get(`/releases/${version}/SHA256SUMS`)!);
  wrongNsFiles.set(`/releases/${version}/SHA256SUMS.sig`, await trusted.sign(sums, "wrong-namespace"));
  const wrongNs = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(wrongNsFiles).fetchFn,
  });
  expect(wrongNs.state).toBe("refused");

  // 4. Signed with sha256 instead of canonical sha512 (must match Rust verifier and Worker).
  const sha256Files = await signedReleaseFiles(trusted, version, "edge");
  sha256Files.set(`/releases/${version}/SHA256SUMS.sig`, await trusted.sign(sums, RELEASE_SIGNER_NAMESPACE, "sha256"));
  const sha256Sig = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(sha256Files).fetchFn,
  });
  expect(sha256Sig.state).toBe("refused");

  // 5. Non-canonical armor (leading whitespace or CRLF line endings) is refused.
  const nonCanonicalFiles = await signedReleaseFiles(trusted, version, "edge");
  const canonicalSig = nonCanonicalFiles.get(`/releases/${version}/SHA256SUMS.sig`)!;
  nonCanonicalFiles.set(`/releases/${version}/SHA256SUMS.sig`, ` ${canonicalSig}`);
  const leadingSpace = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(nonCanonicalFiles).fetchFn,
  });
  expect(leadingSpace.state).toBe("refused");
  nonCanonicalFiles.set(`/releases/${version}/SHA256SUMS.sig`, canonicalSig.replace(/\n/g, "\r\n"));
  const crlfSig = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: trusted.allowedSigners,
    fetchFn: mockFetch(nonCanonicalFiles).fetchFn,
  });
  expect(crlfSig.state).toBe("refused");
});

test("refuses a signed VERSION mismatch or a manifest missing the server binary or the web archive", async () => {
  const signer = await createTestSigner();
  const version = "edge-20261125T050000Z";

  // 1. Signed release whose VERSION is a different version (replay under another pointer).
  const replayFiles = await signedReleaseFiles(signer, "edge-20261124T010000Z", "edge");
  replayFiles.set("/releases/channels/edge.json", JSON.stringify({ version, channel: "edge" }));
  replayFiles.set(`/releases/${version}/SHA256SUMS`, replayFiles.get("/releases/edge-20261124T010000Z/SHA256SUMS")!);
  replayFiles.set(`/releases/${version}/SHA256SUMS.sig`, replayFiles.get("/releases/edge-20261124T010000Z/SHA256SUMS.sig")!);
  replayFiles.set(`/releases/${version}/VERSION`, replayFiles.get("/releases/edge-20261124T010000Z/VERSION")!);
  const replay = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: signer.allowedSigners,
    fetchFn: mockFetch(replayFiles).fetchFn,
  });
  expect(replay.state).toBe("refused");

  // 2. Signed manifest missing the `infraternal` server binary.
  const versionText = `${version}\n`;
  const sumsText = `${await sha256Hex(enc.encode(versionText))}  VERSION\n`;
  const missingServerFiles = new Map<string, string>([
    ["/releases/channels/edge.json", JSON.stringify({ version, channel: "edge" })],
    [`/releases/${version}/SHA256SUMS`, sumsText],
    [`/releases/${version}/SHA256SUMS.sig`, await signer.sign(enc.encode(sumsText))],
    [`/releases/${version}/VERSION`, versionText],
  ]);
  const missingServer = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: signer.allowedSigners,
    fetchFn: mockFetch(missingServerFiles).fetchFn,
  });
  expect(missingServer.state).toBe("refused");

  // 3. Signed manifest listing VERSION and the program but not the web archive: a by-hand install would have an
  // archive nothing checks, so the release gets no download links (#1055).
  const noWebFiles = await signedReleaseFiles(signer, version, "edge", "fake-server-binary", false);
  const noWeb = await resolveChannelRelease({
    channel: "edge",
    allowedSigners: signer.allowedSigners,
    fetchFn: mockFetch(noWebFiles).fetchFn,
  });
  expect(noWeb).toEqual({ state: "refused", channel: "edge", message: expect.stringContaining("missing required files") });
});

/** The arguments a shell hands `curl` for {@link CURL_HTTPS}: its words after `curl`, with the quotes removed. */
const CURL_ARGS: readonly string[] = CURL_HTTPS.split(" ").slice(1).map((word) => word.replaceAll("'", ""));

/** One printed install command case with its expected `curl` and `sh` argument invariants. */
interface WizardCommandCase {
  label: string;
  command: string;
  expectedUrl: string;
  expectedShArgs: string[];
}

/** Runs `shell -n -c <command>` and asserts the shell accepts the command's syntax cleanly. */
function assertShellSyntax(shell: "zsh" | "bash" | "sh", command: string): void {
  const proc = Bun.spawnSync([shell, "-n", "-c", command], {
    stdout: "pipe",
    stderr: "pipe",
  });
  expect({
    shell,
    exitCode: proc.exitCode,
    stderr: proc.stderr.toString("utf8"),
  }).toEqual({
    shell,
    exitCode: 0,
    stderr: "",
  });
}

/**
 * Executes `command` under `shell -c` with a stub `curl` first on `PATH`.
 * The stub records its exact `argv` and feeds `sh` a one-line script that records `sh`'s `argv`,
 * avoiding network access while verifying real word-splitting and quoting in zsh, bash, and sh.
 */
function runUnderShellWithCurlStub(
  shell: "zsh" | "bash" | "sh",
  command: string,
): { exitCode: number; stderr: string; curlArgv: string[]; shArgv: string[] } {
  const dir = mkdtempSync(join(tmpdir(), "infraternal-install-cmd-"));
  try {
    const curlArgvFile = join(dir, "curl-argv");
    const shArgvFile = join(dir, "sh-argv");
    const stubPath = join(dir, "curl");
    writeFileSync(
      stubPath,
      [
        "#!/usr/bin/env sh",
        'printf \'%s\\n\' "$@" > "$CURL_ARGV_FILE"',
        'printf \'printf "%%s\\\\n" "$@" > "$SH_ARGV_FILE"\\n\'',
        "",
      ].join("\n"),
      "utf8",
    );
    chmodSync(stubPath, 0o755);

    const proc = Bun.spawnSync([shell, "-c", command], {
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        PATH: `${dir}:${process.env.PATH ?? ""}`,
        CURL_ARGV_FILE: curlArgvFile,
        SH_ARGV_FILE: shArgvFile,
      },
    });

    const readLines = (path: string): string[] => {
      if (!existsSync(path)) return [];
      const text = readFileSync(path, "utf8");
      if (text === "" || text === "\n") return [];
      return text.replace(/\n$/, "").split("\n");
    };

    return {
      exitCode: proc.exitCode,
      stderr: proc.stderr.toString("utf8"),
      curlArgv: readLines(curlArgvFile),
      shArgv: readLines(shArgvFile),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("web install wizard query parsing validates https origins and defaults safely", () => {
  expect(normalizeServerOrigin("https://ssh.example.test/")).toBe("https://ssh.example.test");
  expect(normalizeServerOrigin("http://ssh.example.test")).toBeUndefined();
  expect(normalizeServerOrigin("https://ssh.example.test/path")).toBeUndefined();
  expect(normalizeServerOrigin("javascript:alert(1)")).toBeUndefined();
  expect(shellQuoteArg("kay's-mac")).toBe("'kay'\\''s-mac'");

  expect(parseInstallWizardQuery("")).toEqual({
    mode: "server",
    platform: "linux",
    channel: "stable",
    server: "",
  });
  // The old `name=` and `root=` parameters are ignored: devices join under the name they report (D339, #799)
  // and joining has no root choice.
  expect(parseInstallWizardQuery("?mode=join&platform=macos&channel=edge&server=https%3A%2F%2Fssh.example.test&name=studio-mac&root=1")).toEqual({
    mode: "join",
    platform: "macos",
    channel: "edge",
    server: "https://ssh.example.test",
  });
  // Passing a valid https server without explicit mode defaults to join.
  expect(parseInstallWizardQuery("?server=https%3A%2F%2Fssh.example.test")).toEqual({
    mode: "join",
    platform: "linux",
    channel: "stable",
    server: "https://ssh.example.test",
  });
});

/** Every install one-liner produced by the site or web install wizard, verified across zsh, bash, and sh. */
const WIZARD_COMMANDS: readonly WizardCommandCase[] = [
  {
    label: "Wizard server (stable)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "server", platform: "linux", channel: "stable", server: "" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: [],
  },
  {
    label: "Wizard server (edge)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "server", platform: "linux", channel: "edge", server: "" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "edge"],
  },
  {
    label: "Wizard join macOS (stable)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "join", platform: "macos", channel: "stable", server: "https://ssh.example.test" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--join", "https://ssh.example.test"],
  },
  {
    label: "Wizard join macOS (edge)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "join", platform: "macos", channel: "edge", server: "https://ssh.example.test" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "edge", "--join", "https://ssh.example.test"],
  },
  {
    label: "Wizard join Linux (stable)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "join", platform: "linux", channel: "stable", server: "https://ssh.example.test" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--join", "https://ssh.example.test"],
  },
  {
    label: "Wizard join Linux (edge, server with an apostrophe)",
    command: buildInstallCommand(DEFAULT_SITE_ORIGIN, { mode: "join", platform: "linux", channel: "edge", server: "https://kay's.example.test" }),
    expectedUrl: "https://infraternal.com/install",
    expectedShArgs: ["--channel", "edge", "--join", "https://kay's.example.test"],
  },
  {
    label: "Landing / static fallback (stable)",
    command: installCommandFor(DEFAULT_SITE_ORIGIN, "stable"),
    expectedUrl: "https://infraternal.com/install.sh",
    expectedShArgs: [],
  },
  {
    label: "Landing / static fallback (edge)",
    command: installCommandFor(DEFAULT_SITE_ORIGIN, "edge"),
    expectedUrl: "https://infraternal.com/install.sh",
    expectedShArgs: ["--channel", "edge"],
  },
];

test("every web install wizard command parses and runs cleanly under zsh, bash, and sh", () => {
  for (const shell of ["zsh", "bash", "sh"] as const) {
    for (const entry of WIZARD_COMMANDS) {
      assertShellSyntax(shell, entry.command);
      const result = runUnderShellWithCurlStub(shell, entry.command);
      expect({ shell, label: entry.label, exitCode: result.exitCode, stderr: result.stderr }).toEqual({
        shell,
        label: entry.label,
        exitCode: 0,
        stderr: "",
      });
      expect(result.curlArgv).toContain(entry.expectedUrl);
      expect(result.shArgv).toEqual(entry.expectedShArgs);
      // Every line, the landing page's included, reaches curl with the shared words as its first arguments (#1080).
      expect(result.curlArgv.slice(0, CURL_ARGS.length)).toEqual([...CURL_ARGS]);
    }
  }
});

test("the Linux join line in the guide is the installer's join mode, and the wizard keeps its join one-liners (D532)", () => {
  // The joining guide gives the same line as step 6 of the install guide: the stable installer in join mode,
  // with no channel option (JDOCS review P2-1, P3-6).
  const guide = readFileSync(join(import.meta.dirname, "../../docs/user/30-hosts/10-joining.md"), "utf8");
  const section = guide.slice(guide.indexOf("## Running `infraternal up`"));
  const block = /```sh\n([\s\S]*?)\n```/.exec(section)?.[1];
  expect(block).toBe(`${installCommandFor(DEFAULT_SITE_ORIGIN, "stable")} -s -- --join https://infra.example.org`);
  expect(guide).toContain("sudo apt-get update && sudo apt-get install curl openssh-client nftables");
  expect(guide).not.toContain("--channel");
  expect(guide).toContain("Macs can join from the next release");
  const edge = buildInstallCommand(DEFAULT_SITE_ORIGIN, {
    mode: "join",
    platform: "linux",
    channel: "edge",
    server: "https://infra.example.org",
  });
  expect(edge).toBe(
    `${CURL_HTTPS} https://infraternal.com/install | sh -s -- --channel edge --join 'https://infra.example.org'`,
  );
  expect(edge).not.toMatch(/\bsudo\b|--root/);
  // The same kind of one-liner as the Mac join, using the wizard's channel value.
  const mac = buildInstallCommand(DEFAULT_SITE_ORIGIN, {
    mode: "join",
    platform: "macos",
    channel: "edge",
    server: "https://infra.example.org",
  });
  expect(edge).toBe(mac);
  const stable = buildInstallCommand(DEFAULT_SITE_ORIGIN, {
    mode: "join",
    platform: "linux",
    channel: "stable",
    server: "https://infra.example.org",
  });
  expect(stable).toBe(
    `${CURL_HTTPS} https://infraternal.com/install | sh -s -- --join 'https://infra.example.org'`,
  );
  expect(stable).not.toContain("/releases/channels/stable.json");
});

test("the download renderer refuses an address that is not plain HTTPS, and quotes shell characters (#1080)", () => {
  expect(curlHttps("https://infraternal.com/install.sh")).toBe(`${CURL_HTTPS} https://infraternal.com/install.sh`);
  // A leading option would come after --proto '=https', and curl keeps the last --proto it reads.
  for (const refused of [
    "--proto =http https://infraternal.com/install.sh",
    "-o/tmp/x https://infraternal.com/install.sh",
    "http://infraternal.com/install.sh",
    "ftp://infraternal.com/install.sh",
    "https://user@infraternal.com/install.sh",
    "https://:secret@infraternal.com/install.sh",
    "https://infraternal.com/install.sh --proto =http",
    "https://infraternal.com/install.sh\nid",
    "https://infraternal.com/\u001b[2Kinstall.sh",
    "not a url",
  ]) {
    expect(() => curlHttps(refused), refused).toThrow("an install command needs a plain https:// address");
  }
  // Shell characters reach curl as one argument, and nothing else runs.
  const injected = "https://infraternal.com/install.sh;touch${IFS}pwned$(touch${IFS}pwned)`touch${IFS}pwned`'\"";
  const command = curlHttps(injected);
  expect(command).toBe(`${CURL_HTTPS} ${shellQuoteArg(injected)}`);
  for (const shell of ["zsh", "bash", "sh"] as const) {
    const result = runUnderShellWithCurlStub(shell, `d=$(mktemp -d) && cd "$d" && ${command}; s=$?; test ! -e pwned || s=9; cd / && rm -rf "$d"; exit $s`);
    expect({ shell, exitCode: result.exitCode, stderr: result.stderr }).toEqual({ shell, exitCode: 0, stderr: "" });
    expect(result.curlArgv).toEqual([...CURL_ARGS, injected]);
  }
});

test("unquoted --proto-redir =https fails under zsh EQUALS expansion (J1499 regression guard)", () => {
  const valid = buildInstallCommand(DEFAULT_SITE_ORIGIN, {
    mode: "join",
    platform: "macos",
    channel: "stable",
    server: "https://ssh.example.test",
  });
  const broken = valid.replace("'=" + "https'", "=https");
  const result = runUnderShellWithCurlStub("zsh", broken);
  expect(result.stderr).toContain("https not found");
  expect(result.curlArgv).toEqual([]);
});

test("the join hints call the computer a device, never a host (D469)", () => {
  for (const hint of Object.values(JOIN_HINTS)) expect(hint).not.toMatch(/\bhosts?\b/i);
  expect(JOIN_HINTS.linux).toBe("Run on the Linux device as your account. It asks for sudo itself, then open the link it prints to approve the device with your passkey.");
});
