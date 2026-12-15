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
import { lstat, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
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
      `  if [ "$join" -eq 1 ]; then\n    join_mac\n    exit\n  fi`,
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
