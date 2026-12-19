// SPDX-License-Identifier: AGPL-3.0-only
/**
 * End-to-end tests for `scripts/release/install.sh` against a local loopback HTTP server (#211, D184, D224, D226).
 *
 * Verifies that:
 * - the embedded trust anchors in `scripts/release/install.sh` match `release/allowed_signers` exactly;
 * - a Mac join accepts only programs signed by the published Apple team, and an installer with no team refuses (#725).
 *
 * The server path (channels, signatures, checksums, the install folder and the printed `server init` line) is tested in
 * `install-server.test.ts` (#1055).
 */
import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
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
  // Every download the installer makes is HTTPS only, redirects included, with TLS 1.2 or newer (#1080).
  expect(script).toContain('--proto "$curl_proto" --proto-redir "$curl_proto" --tlsv1.2');
  expect(script).toContain('curl_proto="=https"');
});

test("the installer header names both paths and the join ends option parsing", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const header = script.split("\nmain()")[0]!;
  expect(header).toContain("Linux x86-64 server");
  expect(header).toContain("Apple silicon Mac");
  expect(script).toContain('"$cli" up -- "$server"');
});

/** A made-up Apple team for the tests; the real one is build configuration and is never in the repository. */
const TEAM = "STANDIN123";

/**
 * Runs the Mac join of `script` on any build host: Apple's tools are replaced by stand-ins, and the bundle counts as signed and
 * notarized by `signingTeam`. The stand-in `codesign` accepts a requirement that names that team or names no team, as Apple's does
 * for any Developer ID certificate. Returns what the installer printed and which release paths it asked for.
 */
async function runMacJoin(script: string, signingTeam: string, extraArgs: readonly string[] = [], edits: readonly [string, string][] = []): Promise<{ code: number; stdout: string; stderr: string; requested: string[] }> {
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

    let standIn = script
      .replace('os="$(uname -s)"', "os=Darwin")
      .replace('arch="$(uname -m)"', "arch=arm64")
      .replace("require_tools id shasum /usr/bin/ditto /usr/bin/codesign /usr/sbin/spctl", "require_tools id")
      .replace("hash_tool=shasum", "hash_tool=sha256sum")
      .replaceAll("/usr/bin/ditto", ditto)
      .replaceAll("/usr/bin/codesign", codesign)
      .replaceAll("/usr/sbin/spctl", spctl)
      .replace(
        /printf '%s\\n' \\\n(?: {4}'[^'\n]*' \\\n)+ {4}> "\$staging\/allowed_signers"/,
        `printf '%s\\n' '${fixture.allowedSignersLine}' > "$staging/allowed_signers"`,
      );
    expect(standIn).toContain(fixture.allowedSignersLine);
    for (const [from, to] of edits) {
      expect(standIn.split(from).length).toBe(2);
      standIn = standIn.replace(from, () => to);
    }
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

/**
 * Creates a private 0700 scratch folder under the real user home so its ancestry up to `/` passes
 * the same root/self ownership and no-group/other-write rule as `up`'s `trusted_image`.
 */
async function makeSafeHomeRoot(prefix: string): Promise<string> {
  const root = await mkdtemp(join(homedir(), `.${prefix}`));
  await chmod(root, 0o700);
  return root;
}

/**
 * Runs the Linux join of `script` on any build host against a signed loopback release. The signed
 * payload is a shell script that records its argument count, argv, uid and path in `record`, then
 * exits with `exitCode`; options can break the signature, signed sum, payload bytes or composite
 * signature length before the program runs. Returns the output and requested release paths.
 */
async function runLinuxJoin(
  script: string,
  options: {
    arch?: string;
    channel?: "stable" | "edge";
    home: string;
    record: string;
    exitCode?: number;
    badSignature?: boolean;
    badSum?: boolean;
    badPayload?: boolean;
    badCsig?: boolean;
    server?: string;
    extraArgs?: string[];
    edits?: [string, string][];
  },
): Promise<{ code: number; stdout: string; stderr: string; requested: string[] }> {
  const dir = await mkdtemp(join(tmpdir(), "install-linux-"));
  try {
    const fixture = await createFixture(dir);
    const channel = options.channel ?? "stable";
    const version = channel === "edge" ? "edge-20261215T000000Z" : "1.4.0";
    const arch = options.arch ?? "x86_64";
    const payloadName = arch === "aarch64" ? "infraternal-aarch64-musl" : "infraternal-x86_64-musl";
    const payload = [
      "#!/bin/sh",
      `printf '%s\\n' "$#" > '${options.record}'`,
      `for arg do printf 'arg:%s\\n' "$arg" >> '${options.record}'; done`,
      `printf 'uid:%s\\n' "$(id -u)" >> '${options.record}'`,
      `printf 'path:%s\\n' "$0" >> '${options.record}'`,
      `exit ${options.exitCode ?? 0}`,
      "",
    ].join("\n");
    const versionText = `${version}\n`;
    const payloadDigest = options.badSum ? sha256("not the payload") : sha256(payload);
    const sums = `${sha256(versionText)}  VERSION\n${payloadDigest}  ${payloadName}\n`;
    const sumsPath = join(dir, "SHA256SUMS");
    await writeFile(sumsPath, sums);
    let signingKey = fixture;
    if (options.badSignature) {
      const otherDir = join(dir, "other");
      await mkdir(otherDir);
      signingKey = await createFixture(otherDir);
    }
    const sumsSig = await signingKey.sign(sumsPath);
    const pointerPath = join(dir, "pointer");
    await writeFile(pointerPath, `${channel}\n${version}\n`);
    const pointerSignature = (await fixture.sign(pointerPath, "infraternal-channel")).trim().split("\n").slice(1, -1).join("");
    let standIn = script
      .replace('os="$(uname -s)"', "os=Linux")
      .replace('arch="$(uname -m)"', `arch=${arch}`)
      .replace(
        /printf '%s\\n' \\\n(?: {4}'[^'\n]*' \\\n)+ {4}> "\$staging\/allowed_signers"/,
        `printf '%s\\n' '${fixture.allowedSignersLine}' > "$staging/allowed_signers"`,
      );
    expect(standIn).toContain(fixture.allowedSignersLine);
    for (const [from, to] of options.edits ?? []) {
      expect(standIn.split(from).length).toBe(2);
      standIn = standIn.replace(from, to);
    }
    const scriptPath = join(dir, "install.sh");
    await writeFile(scriptPath, standIn, { mode: 0o755 });
    const base = `/releases/${version}`;
    const pointerPathname = `/releases/channels/${channel}.json`;
    const files = new Map<string, string | Buffer>([
      [pointerPathname, JSON.stringify({ version, channel })],
      [`${base}/SHA256SUMS`, sums],
      [`${base}/SHA256SUMS.sig`, sumsSig],
      [`${base}/VERSION`, versionText],
      [`${base}/${payloadName}`, options.badPayload ? "#!/bin/sh\nexit 99\n" : payload],
      [`${base}/SHA256SUMS.csig`, options.badCsig ? Buffer.alloc(3372, "csig") : Buffer.alloc(3373, `csig ${version}`)],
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
        const headers = pathname === pointerPathname ? { "X-Infraternal-Channel-Signature": pointerSignature } : undefined;
        return new Response(typeof body === "string" ? body : new Uint8Array(body), headers ? { headers } : {});
      },
    });
    try {
      const args = [
        "sh",
        scriptPath,
        ...(options.channel ? ["--channel", options.channel] : []),
        "--join",
        options.server ?? "https://server.example",
        ...(options.extraArgs ?? []),
      ];
      const proc = Bun.spawn(args, {
        env: { ...process.env, HOME: options.home, INFRATERNAL_RELEASE_ORIGIN: `http://127.0.0.1:${server.port}` },
        stdout: "pipe",
        stderr: "pipe",
      });
      const [code, stdout, stderr] = await Promise.all([
        proc.exited,
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
      ]);
      return { code, stdout, stderr, requested };
    } finally {
      server.stop(true);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("a Linux --join verifies the signed release and runs up as the person, then removes its folder (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-");
  try {
    const home = join(root, "home");
    await mkdir(home, { mode: 0o700 });
    await chmod(home, 0o700);
    for (const arch of ["x86_64", "aarch64"] as const) {
      const record = join(root, `record-${arch}`);
      const result = await runLinuxJoin(script, { arch, home, record });
      expect({ arch, code: result.code }).toEqual({ arch, code: 0 });
      expect(result.stderr).not.toContain("Could not remove");
      const lines = (await readFile(record, "utf8")).trimEnd().split("\n");
      expect(lines[0]).toBe("2");
      expect(lines[1]).toBe("arg:up");
      expect(lines[2]).toBe("arg:https://server.example");
      expect(lines[3]).toBe(`uid:${process.getuid!()}`);
      const executable = lines[4]!.replace(/^path:/, "");
      expect(executable.startsWith(`${home}/infraternal.`)).toBe(true);
      expect(executable).toMatch(/\/infraternal\.[A-Za-z0-9]{6}\/infraternal$/);
      expect(await lstat(dirname(executable)).then(() => true, () => false)).toBe(false);
      expect(await readdir(home)).toEqual([]);
      const payload = arch === "aarch64" ? "infraternal-aarch64-musl" : "infraternal-x86_64-musl";
      expect(result.requested).toContain(`/releases/1.4.0/${payload}`);
      expect(result.requested).toContain("/releases/1.4.0/SHA256SUMS.csig");
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a Linux --join refuses a bad signature, sum, payload or composite signature before up runs (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-bad-");
  try {
    const home = join(root, "home");
    await mkdir(home, { mode: 0o700 });
    await chmod(home, 0o700);
    const cases = [
      { name: "signature", options: { badSignature: true }, words: "The release signature could not be verified" },
      { name: "sum", options: { badSum: true }, words: "The program's checksum does not match the signed list" },
      { name: "payload", options: { badPayload: true }, words: "The program's checksum does not match the signed list" },
      { name: "csig", options: { badCsig: true }, words: "composite signature (SHA256SUMS.csig) is 3372 bytes, not 3373" },
    ] as const;
    for (const item of cases) {
      const record = join(root, `record-${item.name}`);
      const result = await runLinuxJoin(script, { home, record, ...item.options });
      expect({ name: item.name, code: result.code }).not.toEqual({ name: item.name, code: 0 });
      expect(result.stderr).toContain(item.words);
      expect(await lstat(record).then(() => true, () => false)).toBe(false);
      expect(await readdir(home)).toEqual([]);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
  // Many whole installs, each with fresh ssh-keygen signing: about 4 s on an idle device, so bun's 5 s default flakes on a busy one (#1154).
}, 30_000);

test("a Linux --join removes its private folder when up fails (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-fail-");
  try {
    const home = join(root, "home");
    await mkdir(home, { mode: 0o700 });
    await chmod(home, 0o700);
    const record = join(root, "record");
    const result = await runLinuxJoin(script, { home, record, exitCode: 7 });
    expect(result.code).toBe(7);
    expect(result.stderr).toContain("Run the same install command again");
    expect(result.stderr).not.toContain(home);
    expect(await readFile(record, "utf8")).toContain("arg:up\n");
    expect(await readdir(home)).toEqual([]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a Linux --join validates HOME and its ancestors before downloading, and accepts a symlinked HOME (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-home-");
  try {
    // 0775 HOME itself is refused before any HTTP request and stays empty.
    const wideHome = join(root, "wide-home");
    await mkdir(wideHome, { mode: 0o775 });
    await chmod(wideHome, 0o775);
    const wideRes = await runLinuxJoin(script, { home: wideHome, record: join(root, "rec-wide") });
    expect(wideRes.code).not.toBe(0);
    expect(wideRes.stderr).toContain(wideHome);
    expect(wideRes.stderr).toContain("775");
    expect(wideRes.requested).toEqual([]);
    expect(await readdir(wideHome)).toEqual([]);

    // 0775 ancestor of a 0700 HOME is refused before any HTTP request and names the ancestor.
    const wideParent = join(root, "wide-parent");
    const nestedHome = join(wideParent, "home");
    await mkdir(wideParent, { mode: 0o775 });
    await chmod(wideParent, 0o775);
    await mkdir(nestedHome, { mode: 0o700 });
    await chmod(nestedHome, 0o700);
    const ancRes = await runLinuxJoin(script, { home: nestedHome, record: join(root, "rec-anc") });
    expect(ancRes.code).not.toBe(0);
    expect(ancRes.stderr).toContain(wideParent);
    expect(ancRes.stderr).toContain("775");
    expect(ancRes.requested).toEqual([]);
    expect(await readdir(nestedHome)).toEqual([]);

    // A HOME owned by another account (faked via a stat stub on PATH) is refused before any download.
    const otherHome = join(root, "other-owner");
    await mkdir(otherHome, { mode: 0o700 });
    await chmod(otherHome, 0o700);
    const bin = join(root, "bin");
    await mkdir(bin, { mode: 0o755 });
    await writeFile(
      join(bin, "stat"),
      [
        "#!/bin/sh",
        'target=""',
        'for arg do target="$arg"; done',
        `if [ "$target" = '${otherHome}' ]; then printf '65534 700 directory\\n'; exit 0; fi`,
        'exec /usr/bin/stat "$@"',
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const statEdits: [string, string][] = [
      [
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin",
        `PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin`,
      ],
      ["  PATH=/usr/bin:/bin:/usr/sbin:/sbin\n", `  PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin\n`],
    ];
    const ownerRes = await runLinuxJoin(script, {
      home: otherHome,
      record: join(root, "rec-owner"),
      edits: statEdits,
    });
    expect(ownerRes.code).not.toBe(0);
    expect(ownerRes.stderr).toContain(otherHome);
    expect(ownerRes.stderr).toContain("owned by another account");
    expect(ownerRes.requested).toEqual([]);
    expect(await readdir(otherHome)).toEqual([]);

    // A symlinked HOME that resolves to a good 0700 folder is accepted and uses the canonical path.
    const realHome = join(root, "real-home");
    await mkdir(realHome, { mode: 0o700 });
    await chmod(realHome, 0o700);
    const linkHome = join(root, "link-home");
    await symlink(realHome, linkHome);
    const linkRec = join(root, "rec-link");
    const linkRes = await runLinuxJoin(script, { home: linkHome, record: linkRec });
    expect(linkRes.code).toBe(0);
    const lines = (await readFile(linkRec, "utf8")).trimEnd().split("\n");
    const executable = lines[4]!.replace(/^path:/, "");
    expect(executable.startsWith(`${realHome}/infraternal.`)).toBe(true);
    expect(await readdir(realHome)).toEqual([]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a Linux --join refuses root, --root, invalid server origins, unknown CPUs and missing HOME before downloading (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-guards-");
  try {
    const home = join(root, "home");
    await mkdir(home, { mode: 0o700 });
    await chmod(home, 0o700);

    // Running as root (id -u returning 0) is refused before any HTTP request (D532).
    const bin = join(root, "bin");
    await mkdir(bin, { mode: 0o755 });
    await writeFile(join(bin, "id"), "#!/bin/sh\nprintf '0\\n'\n", { mode: 0o755 });
    const rootEdits: [string, string][] = [
      [
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin",
        `PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin`,
      ],
      ["  PATH=/usr/bin:/bin:/usr/sbin:/sbin\n", `  PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin\n`],
    ];
    const asRoot = await runLinuxJoin(script, { home, record: join(root, "rec-uid0"), edits: rootEdits });
    expect(asRoot.code).not.toBe(0);
    expect(asRoot.stderr).toContain("Run this command as your Linux account without sudo.");
    expect(asRoot.requested).toEqual([]);

    // --root is Mac-only; on Linux --join it is a usage error before any HTTP request.
    const withRootFlag = await runLinuxJoin(script, {
      home,
      record: join(root, "rec-rootflag"),
      extraArgs: ["--root"],
    });
    expect(withRootFlag.code).toBe(2);
    expect(withRootFlag.stderr).toContain("usage: install.sh");
    expect(withRootFlag.requested).toEqual([]);

    // Invalid server origins (HTTP or path) fail valid_origin before any HTTP request.
    for (const badServer of ["http://server.example", "https://server.example/path"]) {
      const badOrigin = await runLinuxJoin(script, {
        home,
        record: join(root, "rec-origin"),
        server: badServer,
      });
      expect(badOrigin.code).toBe(2);
      expect(badOrigin.stderr).toContain("Use an HTTPS server address without a path.");
      expect(badOrigin.requested).toEqual([]);
    }

    // Unsupported Linux CPU architecture is refused before any HTTP request.
    const badArch = await runLinuxJoin(script, {
      home,
      record: join(root, "rec-arch"),
      arch: "riscv64",
    });
    expect(badArch.code).not.toBe(0);
    expect(badArch.stderr).toContain("Joining this Linux device needs x86_64 or aarch64, not riscv64");
    expect(badArch.requested).toEqual([]);

    // Missing HOME is refused before any HTTP request.
    const missingHome = await runLinuxJoin(script, {
      home: join(root, "nonexistent"),
      record: join(root, "rec-nohome"),
    });
    expect(missingHome.code).not.toBe(0);
    expect(missingHome.stderr).toContain("writable home folder");
    expect(missingHome.requested).toEqual([]);

    expect(await readdir(home)).toEqual([]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a Linux --join supports --channel edge and never follows a swapped staging link on cleanup (#1055)", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const root = await makeSafeHomeRoot("linux-join-edge-");
  try {
    const home = join(root, "home");
    await mkdir(home, { mode: 0o700 });
    await chmod(home, 0o700);

    // --channel edge fetches edge.json and the signed edge payload.
    const edgeRecord = join(root, "rec-edge");
    const edgeRes = await runLinuxJoin(script, { home, record: edgeRecord, channel: "edge" });
    expect(edgeRes.code).toBe(0);
    expect(edgeRes.requested).toContain("/releases/channels/edge.json");
    expect(edgeRes.requested).toContain("/releases/edge-20261215T000000Z/infraternal-x86_64-musl");
    expect(await readFile(edgeRecord, "utf8")).toContain("arg:up\n");
    expect(await readdir(home)).toEqual([]);

    // Swapping $staging under HOME for a symlink before EXIT must leave the link target untouched.
    const keep = join(root, "keep");
    await mkdir(keep, { mode: 0o755 });
    await writeFile(join(keep, "keep"), "mine\n", { mode: 0o644 });
    const stagePathFile = join(root, "staging-path");
    const swapEdit: [string, string] = [
      `  if [ "$join" -eq 1 ]; then\n    if [ "$os" = Darwin ]; then\n      join_mac\n    else\n      join_linux\n    fi\n    exit\n  fi`,
      `  if [ "$join" -eq 1 ]; then\n    join_linux || :\n    printf '%s\\n' "$staging" > '${stagePathFile}'\n    rm -rf -- "$staging"\n    ln -s '${keep}' "$staging"\n    exit 0\n  fi`,
    ];
    const swapRes = await runLinuxJoin(script, {
      home,
      record: join(root, "rec-swap"),
      edits: [swapEdit],
    });
    expect(swapRes.code).toBe(0);
    expect(await readFile(join(keep, "keep"), "utf8")).toBe("mine\n");
    const staged = (await readFile(stagePathFile, "utf8")).trim();
    expect(staged.startsWith(`${home}/infraternal.`)).toBe(true);
    expect((await lstat(staged)).isSymbolicLink()).toBe(true);
    await rm(staged, { force: true });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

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
  expect(system.stdout).toContain("System service, runs before anyone logs in");
  expect(system.stdout).toContain("Shells         None. A Mac added as root stays on the mesh only");
  expect(system.stdout).toContain("/Library/Application Support/infraternal");
  expect(system.stdout).not.toContain("~/Library");

  const user = await runMacJoin(published, TEAM);
  expect(user.stdout).toContain("Runs while you're logged in");
  expect(user.stdout).not.toContain("Shells");

  // The server download has no system mode: --root without --join is a usage error, before any download.
  const server = await runInstall(INSTALL_SCRIPT, ["--root"], "http://127.0.0.1:9");
  expect(server.code).toBe(2);
  expect(server.stderr).toContain("usage: install.sh");
});

test("a Mac join cleans only its private staging, even if the folder becomes a link (#1055)", async () => {
  const published = publishedInstaller(await readFile(INSTALL_SCRIPT, "utf8"), TEAM);
  const root = await mkdtemp(join(tmpdir(), "mac-keep-"));
  try {
    const keep = join(root, "keep");
    await mkdir(keep, { mode: 0o755 });
    await writeFile(join(keep, "keep"), "mine\n", { mode: 0o644 });
    const record = join(root, "staging-path");
    const swapped: [string, string] = [
      `  if [ "$join" -eq 1 ]; then\n    if [ "$os" = Darwin ]; then\n      join_mac\n    else\n      join_linux\n    fi\n    exit\n  fi`,
      `  if [ "$join" -eq 1 ]; then\n    join_mac || :\n    printf '%s\\n' "$staging" > '${record}'\n    rm -rf -- "$staging"\n    ln -s '${keep}' "$staging"\n    exit 0\n  fi`,
    ];
    const result = await runMacJoin(published, TEAM, [], [swapped]);
    expect(result.code).toBe(0);
    expect(await readFile(join(keep, "keep"), "utf8")).toBe("mine\n");
    const staged = (await readFile(record, "utf8")).trim();
    expect(staged.startsWith("/tmp/infraternal-install.")).toBe(true);
    expect((await lstat(staged)).isSymbolicLink()).toBe(true);
    await rm(staged, { force: true });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a Mac join's cleanup uses no GNU-only stat and removes its /tmp work folder (#1055)", async () => {
  const published = publishedInstaller(await readFile(INSTALL_SCRIPT, "utf8"), TEAM);
  const root = await mkdtemp(join(tmpdir(), "mac-stat-"));
  try {
    const bin = join(root, "bin");
    await mkdir(bin, { mode: 0o755 });
    await writeFile(
      join(bin, "stat"),
      [
        "#!/bin/sh",
        "for arg do",
        '  if [ "$arg" = -c ]; then printf "stat: illegal option -- c\\n" >&2; exit 1; fi',
        "done",
        'exec /usr/bin/stat "$@"',
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const edits: [string, string][] = [
      [
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin",
        `PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin:/run/current-system/sw/bin`,
      ],
      ["  PATH=/usr/bin:/bin:/usr/sbin:/sbin\n", `  PATH='${bin}':/usr/bin:/bin:/usr/sbin:/sbin\n`],
    ];
    const before = new Set((await readdir("/tmp")).filter((name) => name.startsWith("infraternal-install.")));
    const result = await runMacJoin(published, TEAM, [], edits);
    const fresh = (await readdir("/tmp")).filter((name) => name.startsWith("infraternal-install.") && !before.has(name));
    try {
      expect(result.stderr).toContain("Run this command in Terminal to continue.");
      expect(result.stderr).not.toContain("illegal option");
      expect(result.stderr).not.toContain("Could not remove");
      expect(fresh).toEqual([]);
    } finally {
      for (const name of fresh) await rm(join("/tmp", name), { recursive: true, force: true });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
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
