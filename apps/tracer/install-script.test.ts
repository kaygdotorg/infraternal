// SPDX-License-Identifier: AGPL-3.0-only
/**
 * End-to-end tests for `scripts/release/install.sh` against a local loopback HTTP server (#211, D184, D224, D226).
 *
 * Verifies that:
 * - the embedded trust anchors in `scripts/release/install.sh` match `release/allowed_signers` exactly;
 * - the default invocation resolves `stable.json` and never falls back to `edge.json`;
 * - `--channel edge` resolves `edge.json`, verifies `ssh-keygen -Y verify`, `VERSION`, and `infraternal` SHA-256;
 * - a tampered signature, untrusted key, mismatched `VERSION`, or tampered binary is refused with no output written;
 * - a Mac join accepts only programs signed by the published Apple team, and an installer with no team refuses (#725).
 */
import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { APPLE_TEAM_PLACEHOLDER, publishedInstaller } from "./site-build";

/** Repository root resolved from `apps/tracer/`. */
const REPO_ROOT = resolve(import.meta.dirname, "../..");

/** Path to the shipping POSIX installer script. */
const INSTALL_SCRIPT = resolve(REPO_ROOT, "scripts/release/install.sh");

/** Path to the canonical release trust anchors. */
const ALLOWED_SIGNERS = resolve(REPO_ROOT, "release/allowed_signers");

/** Computes the lowercase SHA-256 hex digest of `text`. */
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

/** Generates an ephemeral Ed25519 keypair using `ssh-keygen` and signs a release manifest. */
async function createFixture(dir: string): Promise<{
  allowedSignersLine: string;
  sign(path: string, namespace?: string): Promise<string>;
}> {
  const keyPath = join(dir, "release_key");
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath], { stdio: "pipe" });
  const pub = (await readFile(`${keyPath}.pub`, "utf8")).trim().split(/\s+/);
  const allowedSignersLine = `release@infraternal.com namespaces="infraternal-release" ${pub[0]} ${pub[1]} fixture-key`;
  return {
    allowedSignersLine,
    async sign(path: string, namespace = "infraternal-release"): Promise<string> {
      execFileSync("ssh-keygen", ["-q", "-Y", "sign", "-f", keyPath, "-n", namespace, path], {
        stdio: "pipe",
      });
      return readFile(`${path}.sig`, "utf8");
    },
  };
}

/** Runs `scriptPath` with `args` against `origin`, returning exit code, stdout, and stderr. */
async function runInstall(
  scriptPath: string,
  args: string[],
  origin: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn(["sh", scriptPath, ...args], {
    env: {
      ...process.env,
      INFRATERNAL_RELEASE_ORIGIN: origin,
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [code, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  return { code, stdout, stderr };
}

test("install.sh embeds the exact production release/allowed_signers trust anchors", async () => {
  const canonical = (await readFile(ALLOWED_SIGNERS, "utf8"))
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  expect(canonical.length).toBe(2);
  for (const line of canonical) expect(script).toContain(line);
  expect(script).toContain('--proto "$curl_proto" --proto-redir "$curl_proto"');
  expect(script).toContain('curl_proto="=https"');
});

test("the installer header names both paths and the join ends option parsing", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const header = script.split("\nmain()")[0]!;
  expect(header).toContain("Linux x86-64 server");
  expect(header).toContain("Apple silicon Mac");
  expect(script).toContain('"$cli" up -- "$server"');
});

test("install.sh resolves stable/edge pointers, verifies signatures and checksums, and refuses tampering", async () => {
  const dir = await mkdtemp(join(tmpdir(), "install-sh-"));
  try {
    const fixture = await createFixture(dir);

    // Prepare a test copy of install.sh with the ephemeral test key substituted for the production keys.
    // Run the Linux download branch on either supported build architecture.
    const rawScript = (await readFile(INSTALL_SCRIPT, "utf8"))
      .replace('os="$(uname -s)"', "os=Linux")
      .replace('arch="$(uname -m)"', "arch=x86_64");
    const untrustedScript = join(dir, "production-keys.sh");
    await writeFile(untrustedScript, rawScript);
    const testScript = join(dir, "install.sh");
    const replaced = rawScript.replace(
      /cat <<'EOF' > "\$staging\/allowed_signers"[\s\S]*?\nEOF/,
      `cat <<'EOF' > "$staging/allowed_signers"\n${fixture.allowedSignersLine}\nEOF`,
    );
    expect(replaced).not.toBe(rawScript);
    await writeFile(testScript, replaced, { mode: 0o755 });

    const stableVersion = "1.4.0";
    const edgeVersion = "edge-20261129T050000Z";
    const binaryPayload = "#!/bin/sh\necho infraternal-test-binary\n";
    const pointerSignatures = new Map<string, string>();

    /** Builds signed release files on disk and returns a pathname-to-body map. */
    const makeRelease = async (version: string, channel: "stable" | "edge"): Promise<Map<string, string>> => {
      const versionText = `${version}\n`;
      const sumsText = `${sha256(versionText)}  VERSION\n${sha256(binaryPayload)}  infraternal\n`;
      const sumsPath = join(dir, `${version}.SHA256SUMS`);
      await writeFile(sumsPath, sumsText);
      const sigText = await fixture.sign(sumsPath);
      const pointerPath = join(dir, `${version}.pointer`);
      await writeFile(pointerPath, `${channel}\n${version}\n`);
      const signature = await fixture.sign(pointerPath, "infraternal-channel");
      const channelPath = `/releases/channels/${channel}.json`;
      pointerSignatures.set(channelPath, signature.trim().split("\n").slice(1, -1).join(""));
      return new Map<string, string>([
        [channelPath, JSON.stringify({ version, channel })],
        [`/releases/${version}/SHA256SUMS`, sumsText],
        [`/releases/${version}/SHA256SUMS.sig`, sigText],
        [`/releases/${version}/VERSION`, versionText],
        [`/releases/${version}/infraternal`, binaryPayload],
      ]);
    };

    let files = new Map<string, string>();
    let redirectPointer = false;
    const requested: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        requested.push(pathname);
        const signature = pointerSignatures.get(pathname);
        const headers = new Headers();
        if (signature) headers.set("X-Infraternal-Channel-Signature", signature);
        if (redirectPointer && pathname === "/releases/channels/stable.json") {
          headers.set("Location", "/redirected-pointer");
          return new Response(null, { status: 307, headers });
        }
        const body = files.get(pathname);
        if (body === undefined) return new Response("not found", { status: 404 });
        return new Response(body, { status: 200, headers });
      },
    });
    const origin = `http://127.0.0.1:${server.port}`;

    try {
      // 1. Empty stable channel refuses and never falls back to edge.
      files = await makeRelease(edgeVersion, "edge");
      requested.length = 0;
      const outEmpty = join(dir, "out-empty");
      const emptyRes = await runInstall(testScript, ["--output", outEmpty], origin);
      expect(emptyRes.code).not.toBe(0);
      expect(emptyRes.stderr).toContain("no stable release yet");
      expect(requested).toEqual(["/releases/channels/stable.json"]);

      // 2. Explicit --channel edge succeeds and installs executable binary.
      const outEdge = join(dir, "out-edge");
      const edgeRes = await runInstall(testScript, ["--channel", "edge", "--output", outEdge], origin);
      expect(edgeRes.code).toBe(0);
      expect(edgeRes.stdout).toContain(edgeVersion);
      expect(await readFile(outEdge, "utf8")).toBe(binaryPayload);
      expect((await stat(outEdge)).mode & 0o111).not.toBe(0);

      // 3. Default (stable) succeeds when stable is published.
      files = await makeRelease(stableVersion, "stable");
      const outStable = join(dir, "out-stable");
      const stableRes = await runInstall(testScript, ["--output", outStable], origin);
      expect(stableRes.code).toBe(0);
      expect(stableRes.stdout).toContain(stableVersion);
      expect(await readFile(outStable, "utf8")).toBe(binaryPayload);

      // 4. Shipping install.sh (production keys) refuses a release signed by the ephemeral test key.
      const outUntrusted = join(dir, "out-untrusted");
      const untrustedRes = await runInstall(untrustedScript, ["--output", outUntrusted], origin);
      expect(untrustedRes.code).not.toBe(0);
      expect(untrustedRes.stderr).toContain("signature could not be verified");
      await expect(stat(outUntrusted)).rejects.toThrow();

      // 5. Tampered binary (bad checksum) is refused and leaves no output file.
      const tamperedBinFiles = await makeRelease(stableVersion, "stable");
      tamperedBinFiles.set(`/releases/${stableVersion}/infraternal`, "tampered-payload");
      files = tamperedBinFiles;
      const outTamperedBin = join(dir, "out-tampered-bin");
      const tamperedBinRes = await runInstall(testScript, ["--output", outTamperedBin], origin);
      expect(tamperedBinRes.code).not.toBe(0);
      expect(tamperedBinRes.stderr).toContain("checksum mismatch");
      await expect(stat(outTamperedBin)).rejects.toThrow();

      // 6. Cross-channel pointer (stable.json pointing to edge version) is refused.
      const crossFiles = await makeRelease(edgeVersion, "edge");
      crossFiles.set("/releases/channels/stable.json", JSON.stringify({ version: edgeVersion, channel: "stable" }));
      files = crossFiles;
      const outCross = join(dir, "out-cross");
      const crossRes = await runInstall(testScript, ["--output", outCross], origin);
      expect(crossRes.code).not.toBe(0);
      expect(crossRes.stderr).toContain("another channel");
      await expect(stat(outCross)).rejects.toThrow();

      // 7. Refuses when --output is an existing directory, leaving it untouched.
      files = await makeRelease(stableVersion, "stable");
      const outDir = join(dir, "existing-dir");
      await mkdir(outDir);
      const dirRes = await runInstall(testScript, ["--output", outDir], origin);
      expect(dirRes.code).not.toBe(0);
      expect(dirRes.stderr).toContain("is a directory");
      expect(await readdir(outDir)).toEqual([]);

      // 8. Atomic replacement of an existing file leaves no stray temp files beside --output.
      const atomicDir = join(dir, "atomic-dest");
      await mkdir(atomicDir);
      const atomicOut = join(atomicDir, "infraternal");
      await writeFile(atomicOut, "old-binary");
      const atomicRes = await runInstall(testScript, ["--output", atomicOut], origin);
      expect(atomicRes.code).toBe(0);
      expect(await readFile(atomicOut, "utf8")).toBe(binaryPayload);
      expect(await readdir(atomicDir)).toEqual(["infraternal"]);

      // The manifest alone cannot authorize an unsigned or edited channel pointer.
      files = await makeRelease(stableVersion, "stable");
      const stablePointer = "/releases/channels/stable.json";
      const goodSignature = pointerSignatures.get(stablePointer)!;
      for (const signature of [undefined, "A" + goodSignature.slice(1)]) {
        if (signature) pointerSignatures.set(stablePointer, signature);
        else pointerSignatures.delete(stablePointer);
        requested.length = 0;
        const out = join(dir, "out-refused-pointer");
        const result = await runInstall(testScript, ["--output", out], origin);
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain("channel pointer signature");
        expect(requested).toEqual(["/releases/channels/stable.json"]);
        await expect(stat(out)).rejects.toThrow();
      }

      // A redirect can only supply its own headers. The final pointer must have a signature.
      files.set("/redirected-pointer", files.get(stablePointer)!);
      pointerSignatures.set(stablePointer, goodSignature);
      redirectPointer = true;
      requested.length = 0;
      const redirected = await runInstall(testScript, ["--output", join(dir, "out-redirect")], origin);
      expect(redirected.code).not.toBe(0);
      expect(redirected.stderr).toContain("channel pointer signature");
      expect(requested).toEqual([stablePointer, "/redirected-pointer"]);
      redirectPointer = false;

      // A complete, correctly signed old release is still below the installer floor.
      for (const [version, channel] of [["0.0.9", "stable"], ["edge-20261128T235959Z", "edge"]] as const) {
        files = await makeRelease(version, channel);
        requested.length = 0;
        const out = join(dir, "out-below-floor");
        const result = await runInstall(testScript, ["--channel", channel, "--output", out], origin);
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain("older than the minimum");
        expect(requested).toEqual([`/releases/channels/${channel}.json`]);
        await expect(stat(out)).rejects.toThrow();
      }
    } finally {
      server.stop(true);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

/** A made-up Apple team for the tests; the real one is build configuration and is never in the repository. */
const TEAM = "STANDIN123";

/**
 * Runs the Mac join of `script` on any build host: Apple's tools are replaced by stand-ins, and the bundle counts as signed and
 * notarized by `signingTeam`. The stand-in `codesign` accepts a requirement that names that team or names no team, as Apple's does
 * for any Developer ID certificate. Returns what the installer printed and which release paths it asked for.
 */
async function runMacJoin(script: string, signingTeam: string, extraArgs: readonly string[] = []): Promise<{ code: number; stdout: string; stderr: string; requested: string[] }> {
  const dir = await mkdtemp(join(tmpdir(), "install-mac-"));
  try {
    const fixture = await createFixture(dir);
    const version = "1.4.0";
    const bundle = "not-really-a-zip";
    const versionText = `${version}\n`;
    const sumsPath = join(dir, "SHA256SUMS");
    await writeFile(sumsPath, `${sha256(versionText)}  VERSION\n${sha256(bundle)}  infraternal-macos-arm64.zip\n`);
    const sums = await readFile(sumsPath, "utf8");
    const sums_sig = await fixture.sign(sumsPath);
    const pointerPath = join(dir, "pointer");
    await writeFile(pointerPath, `stable\n${version}\n`);
    const pointerSignature = (await fixture.sign(pointerPath, "infraternal-channel")).trim().split("\n").slice(1, -1).join("");

    const tool = async (name: string, body: string): Promise<string> => {
      const path = join(dir, name);
      await writeFile(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
      return path;
    };
    const codesign = await tool("codesign", [
      'requirement=""',
      'while [ "$#" -gt 0 ]; do if [ "$1" = -R ]; then requirement="$2"; shift; fi; shift; done',
      `case "$requirement" in *'certificate leaf[subject.OU] = "'*) case "$requirement" in *'certificate leaf[subject.OU] = "${signingTeam}"'*) exit 0 ;; *) exit 3 ;; esac ;; *) exit 0 ;; esac`,
    ].join("\n"));
    const ditto = await tool("ditto", `mkdir -p "$4/infraternal-macos-arm64-${version}-fixture"`);
    const spctl = await tool("spctl", "exit 0");

    const standIn = script
      .replace('os="$(uname -s)"', "os=Darwin")
      .replace('arch="$(uname -m)"', "arch=arm64")
      .replace("require_tools id shasum /usr/bin/ditto /usr/bin/codesign /usr/sbin/spctl", "require_tools id")
      .replace("hash_tool=shasum", "hash_tool=sha256sum")
      .replaceAll("/usr/bin/ditto", ditto)
      .replaceAll("/usr/bin/codesign", codesign)
      .replaceAll("/usr/sbin/spctl", spctl)
      .replace(
        /cat <<'EOF' > "\$staging\/allowed_signers"[\s\S]*?\nEOF/,
        `cat <<'EOF' > "$staging/allowed_signers"\n${fixture.allowedSignersLine}\nEOF`,
      );
    const scriptPath = join(dir, "install.sh");
    await writeFile(scriptPath, standIn, { mode: 0o755 });

    const files = new Map<string, string>([
      ["/releases/channels/stable.json", JSON.stringify({ version, channel: "stable" })],
      [`/releases/${version}/SHA256SUMS`, sums],
      [`/releases/${version}/SHA256SUMS.sig`, sums_sig],
      [`/releases/${version}/VERSION`, versionText],
      [`/releases/${version}/infraternal-macos-arm64.zip`, bundle],
    ]);
    const requested: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        const pathname = new URL(req.url).pathname;
        requested.push(pathname);
        const body = files.get(pathname);
        if (body === undefined) return new Response("not found", { status: 404 });
        const headers = pathname === "/releases/channels/stable.json" ? { "X-Infraternal-Channel-Signature": pointerSignature } : undefined;
        return new Response(body, headers ? { headers } : {});
      },
    });
    try {
      const result = await runInstall(scriptPath, ["--join", "https://server.example", ...extraArgs], `http://127.0.0.1:${server.port}`);
      return { code: result.code, stdout: result.stdout, stderr: result.stderr, requested };
    } finally {
      server.stop(true);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("the published installer adds a Mac only when its programs are signed by our Apple team", async () => {
  const published = publishedInstaller(await readFile(INSTALL_SCRIPT, "utf8"), TEAM);

  // Our team passes the signature step and reaches the confirmation, which needs a terminal.
  const ours = await runMacJoin(published, TEAM);
  expect(ours.stderr).toContain("Run this command in Terminal to continue.");

  // Another Apple developer's signed and notarized bundle stops at the signature step.
  const other = await runMacJoin(published, "OTHERTEAM9");
  expect(other.code).not.toBe(0);
  expect(other.stderr).toContain("could not verify the signed and notarized bundle");
  expect(other.stderr).not.toContain(TEAM);
});

test("--root adds the Mac as a mesh-only system service, and only a Mac join takes it (#799)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  expect(script).toContain('"$cli" up --system -- "$server"');
  const published = publishedInstaller(script, TEAM);

  // The summary, shown before the terminal check and the consent prompt, says a root Mac gets no shells (D354).
  const system = await runMacJoin(published, TEAM, ["--root"]);
  expect(system.stderr).toContain("Run this command in Terminal to continue.");
  expect(system.stdout).toContain("System service, runs before anyone signs in");
  expect(system.stdout).toContain("Shells         None. A Mac added as root stays on the mesh only");
  expect(system.stdout).toContain("/Library/Application Support/infraternal");
  expect(system.stdout).not.toContain("~/Library");

  const user = await runMacJoin(published, TEAM);
  expect(user.stdout).toContain("Runs while you are signed in");
  expect(user.stdout).not.toContain("Shells");

  // The server download has no system mode: --root without --join is a usage error, before any download.
  const server = await runInstall(INSTALL_SCRIPT, ["--root"], "http://127.0.0.1:9");
  expect(server.code).toBe(2);
  expect(server.stderr).toContain("usage: install.sh");
});

test("an installer without an Apple team refuses a Mac join before it downloads anything", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  expect(script.split(APPLE_TEAM_PLACEHOLDER).length).toBe(2);
  for (const bad of [script, ...["short", "lowercase1", "TOOLONG1234"].map((value) => script.replace(APPLE_TEAM_PLACEHOLDER, value))]) {
    const result = await runMacJoin(bad, TEAM);
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain("cannot check who signed the Mac programs");
    expect(result.requested).toEqual([]);
  }
});

test("the site build refuses a value that is not a team ID and never repeats it", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  for (const bad of ["", "lowercase1", "ABCDE1234", "ABCDE123456", 'ABCDE"2345']) {
    expect(() => publishedInstaller(script, bad)).toThrow("ten capital letters or digits");
  }
  expect(() => publishedInstaller("no placeholder", TEAM)).toThrow("exactly once");
  expect(publishedInstaller(script, TEAM)).not.toContain(APPLE_TEAM_PLACEHOLDER);
  expect(publishedInstaller(script, undefined)).toBe(script);
});
