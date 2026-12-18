// SPDX-License-Identifier: AGPL-3.0-only
/**
 * End-to-end tests for the server path of `scripts/release/install.sh` (#1055, owner ruling Q14.1 a; #211, D184, D224).
 *
 * The installer downloads the whole signed release (program, web app archive, signed list and both signatures) into a
 * folder only root can change, and prints the `server init` line to run next. These tests serve a release signed by a
 * throwaway key from a loopback HTTP server and run the real script with three test-only substitutions: the platform
 * (so any build host runs the Linux path), the trusted keys, and the account that counts as root (the test's own, so
 * the root step runs without sudo). They check that:
 * - a good release lands complete, root's (here: the test account's) and closed to writes, and the init line follows;
 * - a bad signature, a bad sum, a composite signature of the wrong length, an unsigned or edited channel pointer,
 *   another channel, or a release below the floor is refused with nothing installed;
 * - root repeats every check on its own downloads and never reads what the person's run downloaded;
 * - an install folder another account could change is refused before anything is downloaded;
 * - an install switches the whole folder under a lock, and a run stopped between the switch's steps is undone
 *   by its trap or, after a kill, by the next run;
 * - only a missing folder or a release folder this installer wrote is installed into, so `--dir` cannot replace
 *   a system folder; anything else is refused before any write;
 * - a device that is not Linux x86-64 is refused with the one supported platform named;
 * - pipes, `NO_COLOR`, `TERM=dumb` and a non-UTF-8 locale get plain ASCII, and a capable terminal gets the marks,
 *   in the normal ANSI colors on a light background (`COLORFGBG`) and the bright ones otherwise;
 * - every option in the printed init line is one `server init` accepts in the code.
 */
import { expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmod, link, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, stat, symlink, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

/** Repository root resolved from `apps/tracer/`. */
const REPO_ROOT = resolve(import.meta.dirname, "../..");

/** Path to the shipping POSIX installer script. */
const INSTALL_SCRIPT = resolve(REPO_ROOT, "scripts/release/install.sh");

/** Where `server init`'s options are declared (the action's input schema). */
const SERVER_CLI = resolve(REPO_ROOT, "crates/infraternal-server/src/cli.rs");

/** The files a complete installed release holds, the set `server init` seeds root's release folder from. */
const RELEASE_FILES = ["SHA256SUMS", "SHA256SUMS.csig", "SHA256SUMS.sig", "VERSION", "infraternal", "infraternal-web.tar"];

/** The installer's fixed root-owned ownership marker inside a release folder it wrote. */
const INSTALL_MARKER = "infraternal-install-owner";

/** Everything an install folder this installer wrote holds: the six release files and the ownership marker. */
const INSTALLED_FILES = [...RELEASE_FILES, INSTALL_MARKER];

/** Lowercase SHA-256 hex digest of `data`. */
const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

/** The line that sends a run that already is root straight to the root step (scripts/release/install.sh). */
const ROOT_DISPATCH = '  if [ "$join" -eq 0 ] && [ "$root_install" = 0 ] && [ "$(id -u)" = "$root_uid" ]; then';

/** What one installer run printed. */
type Run = { code: number; stdout: string; stderr: string };

/** Signs files with a fresh Ed25519 key, the stand-in for the release key. */
async function signer(dir: string): Promise<{ allowedSignersLine: string; sign(path: string, namespace?: string): Promise<string> }> {
  const keyPath = join(dir, `key-${randomBytes(4).toString("hex")}`);
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyPath], { stdio: "pipe" });
  const pub = (await readFile(`${keyPath}.pub`, "utf8")).trim().split(/\s+/);
  return {
    allowedSignersLine: `release@infraternal.com namespaces="infraternal-release" ${pub[0]} ${pub[1]} fixture-key`,
    async sign(path, namespace = "infraternal-release") {
      execFileSync("ssh-keygen", ["-q", "-Y", "sign", "-f", keyPath, "-n", namespace, path], { stdio: "pipe" });
      return readFile(`${path}.sig`, "utf8");
    },
  };
}

/**
 * The installer with the test substitutions. `rootUid` is the account that counts as root: the test's own runs the root
 * step directly; 0 keeps production's rule, under which the test's own folders belong to "another account".
 */
async function standIn(path: string, allowedSignersLine: string, rootUid: number = process.getuid!(), edits: [string, string][] = []): Promise<string> {
  const raw = await readFile(INSTALL_SCRIPT, "utf8");
  const testLock = join(dirname(path), "global-install.lock");
  const script = raw
    .replace('os="$(uname -s)"', "os=Linux")
    .replace('arch="$(uname -m)"', "arch=x86_64")
    .replace("root_uid=0 root_gid=0", `root_uid=${rootUid} root_gid=${rootUid === 0 ? 0 : process.getgid!()}`)
    .replace("lock=/run/infraternal-install.lock", `lock='${testLock}'`)
    .replace(/printf '%s\\n' \\\n(?: {4}'[^'\n]*' \\\n)+ {4}> "\$staging\/allowed_signers"/, `printf '%s\\n' '${allowedSignersLine}' > "$staging/allowed_signers"`);
  for (const changed of ["os=Linux", "arch=x86_64", `root_uid=${rootUid} `, allowedSignersLine]) expect(script).toContain(changed);
  let edited = script;
  for (const [from, to] of edits) {
    expect(edited.split(from).length).toBe(2);
    edited = edited.replace(from, () => to); // a function, so `$$` in `to` stays literal
  }
  await writeFile(path, edited, { mode: 0o755 });
  return path;
}

/** The environment of a run: a fixed, plain one unless the case overrides it. */
function runEnv(origin: string, extra: Record<string, string | undefined> = {}): Record<string, string> {
  const env: Record<string, string | undefined> = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: process.env.TMPDIR,
    LANG: "C.UTF-8",
    TERM: "xterm-256color",
    INFRATERNAL_RELEASE_ORIGIN: origin,
    ...extra,
  };
  return Object.fromEntries(Object.entries(env).filter((entry): entry is [string, string] => entry[1] !== undefined));
}

/** Runs `script` with `args`, its output on pipes. */
async function run(script: string, args: string[], origin: string, extra: Record<string, string | undefined> = {}): Promise<Run> {
  const proc = Bun.spawn(["sh", script, ...args], { env: runEnv(origin, extra), stdout: "pipe", stderr: "pipe" });
  const [code, stdout, stderr] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  return { code, stdout, stderr };
}

/** Runs `script` on a pseudo-terminal (both streams), returning everything it printed there. */
async function runOnTerminal(script: string, args: string[], origin: string, extra: Record<string, string | undefined> = {}): Promise<Run> {
  const helper = [
    "import os, pty, sys",
    "pid, fd = pty.fork()",
    "if pid == 0:",
    "    os.execvp(sys.argv[1], sys.argv[1:])",
    "chunks = []",
    "while True:",
    "    try:",
    "        data = os.read(fd, 65536)",
    "    except OSError:",
    "        break",
    "    if not data:",
    "        break",
    "    chunks.append(data)",
    "_, status = os.waitpid(pid, 0)",
    "sys.stdout.buffer.write(b''.join(chunks))",
    "sys.exit(os.waitstatus_to_exitcode(status))",
  ].join("\n");
  const proc = Bun.spawn(["python3", "-I", "-c", helper, "sh", script, ...args], { env: runEnv(origin, extra), stdout: "pipe", stderr: "pipe" });
  const [code, stdout, stderr] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  return { code, stdout, stderr };
}

/** Builds and serves signed releases; `files` maps a request path to its body and may be edited between runs. */
async function releaseServer(dir: string) {
  const key = await signer(dir);
  const pointerSignatures = new Map<string, string>();
  let files = new Map<string, string | Buffer>();
  const requested: string[] = [];
  let redirectPointer = false;
  let onRequest: (pathname: string) => void = () => {};
  const make = async (version: string, channel: "stable" | "edge"): Promise<Map<string, string | Buffer>> => {
    const versionText = `${version}\n`;
    const program = `#!/bin/sh\necho infraternal ${version}\n`;
    const web = `web app ${version}\n`;
    const sums = `${sha256(versionText)}  VERSION\n${sha256(program)}  infraternal\n${sha256(web)}  infraternal-web.tar\n`;
    const sumsPath = join(dir, `${version}.SHA256SUMS`);
    await writeFile(sumsPath, sums);
    const sig = await key.sign(sumsPath);
    const pointerPath = join(dir, `${version}.${channel}.pointer`);
    await writeFile(pointerPath, `${channel}\n${version}\n`);
    const pointerSig = await key.sign(pointerPath, "infraternal-channel");
    const channelPath = `/releases/channels/${channel}.json`;
    pointerSignatures.set(channelPath, pointerSig.trim().split("\n").slice(1, -1).join(""));
    return new Map<string, string | Buffer>([
      [channelPath, JSON.stringify({ version, channel })],
      [`/releases/${version}/SHA256SUMS`, sums],
      [`/releases/${version}/SHA256SUMS.sig`, sig],
      // Same bytes for the same version, so a release can be made again and compared by content.
      [`/releases/${version}/SHA256SUMS.csig`, Buffer.alloc(3373, `csig ${version}`)],
      [`/releases/${version}/VERSION`, versionText],
      [`/releases/${version}/infraternal`, program],
      [`/releases/${version}/infraternal-web.tar`, web],
    ]);
  };
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const pathname = new URL(req.url).pathname;
      requested.push(pathname);
      onRequest(pathname);
      const headers = new Headers();
      const signature = pointerSignatures.get(pathname);
      if (signature) headers.set("X-Infraternal-Channel-Signature", signature);
      if (redirectPointer && pathname === "/releases/channels/stable.json") {
        headers.set("Location", "/redirected-pointer");
        return new Response(null, { status: 307, headers });
      }
      const body = files.get(pathname);
      if (body === undefined) return new Response("not found", { status: 404 });
      return new Response(typeof body === "string" ? body : new Uint8Array(body), { status: 200, headers });
    },
  });
  return {
    key,
    make,
    pointerSignatures,
    requested,
    origin: `http://127.0.0.1:${server.port}`,
    get files() { return files; },
    set files(value) { files = value; },
    set redirect(value: boolean) { redirectPointer = value; },
    set onRequest(value: (pathname: string) => void) { onRequest = value; },
    stop: () => server.stop(true),
  };
}

/**
 * Where every scratch folder is made: always `/tmp`, never `TMPDIR`. Tests pass `--dir` paths inside the scratch
 * folder, and the installer refuses any `--dir` with a hidden part (a name starting with `.`). A `TMPDIR` such as
 * `$HOME/.t/run` (as on the CI runner) would make every one of those paths illegal, so the tests would check the path
 * rule instead of what they are about. `/tmp` has no hidden part on every system these tests run on.
 */
const SCRATCH_BASE = "/tmp";

/** A fresh scratch folder for one test under {@link SCRATCH_BASE}, removed afterwards by its exact path. */
async function scratch<T>(body: (dir: string) => Promise<T>): Promise<T> {
  const dir = await mkdtemp(join(SCRATCH_BASE, "install-server-"));
  try {
    return await body(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** True when `path` does not exist. */
const absent = async (path: string): Promise<boolean> => lstat(path).then(() => false, () => true);

/** Marks and escapes that only a styled terminal may get. */
const STYLED = /[✓✗●…→]|\x1b\[/u;

test("a good release lands whole in a closed folder, and the server init line follows", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      release.files = await release.make("1.4.0", "stable");
      const target = join(dir, "opt", "infraternal");
      const result = await run(script, ["--dir", target], release.origin, { SSH_CONNECTION: "192.0.2.1 50000 192.0.2.2 2222" });
      expect(result.stderr).not.toMatch(STYLED);
      expect(result.code).toBe(0);
      // Exactly the release files and the installer's marker, root's (here the test account's) and closed to writes;
      // only the program runs.
      expect((await readdir(target)).sort()).toEqual([...INSTALLED_FILES].sort());
      for (const folder of [join(dir, "opt"), target]) expect((await stat(folder)).mode & 0o7777).toBe(0o755);
      for (const name of RELEASE_FILES) {
        const info = await lstat(join(target, name));
        expect(info.isFile()).toBe(true);
        expect(info.uid).toBe(process.getuid!());
        expect(info.mode & 0o777).toBe(name === "infraternal" ? 0o755 : 0o644);
        expect(await readFile(join(target, name))).toEqual(Buffer.from(release.files.get(`/releases/1.4.0/${name}`)!));
      }
      const marker = await lstat(join(target, INSTALL_MARKER));
      expect(marker.isFile()).toBe(true);
      expect(marker.nlink).toBe(1);
      expect(marker.uid).toBe(process.getuid!());
      expect(marker.mode & 0o777).toBe(0o644);
      // Pipes get plain words: no marks, no color, `->` for a next action.
      expect(result.stdout).not.toMatch(STYLED);
      expect(result.stdout).toContain(`Verified infraternal 1.4.0 (stable) for Linux x86-64\n`);
      expect(result.stdout).toContain(`Installed infraternal 1.4.0 in ${target}\n`);
      expect(result.stdout).toContain(`  Program      ${target}/infraternal\n`);
      // It says which signatures it checked itself and which one server init checks.
      expect(result.stdout).toContain("  Checked      SHA256SUMS.sig, then each file against SHA256SUMS\n");
      expect(result.stdout).toContain("  Init checks  SHA256SUMS.csig, before it uses this release\n");
      expect(result.stdout).toContain("-> Set up the server with this command.");
      // The init line runs the installed program; the account that is root needs no sudo; the SSH port is this session's.
      expect(result.stdout).toContain(
        [
          `    ${target}/infraternal server init --system \\`,
          "      --public-origin https://<domain> \\",
          "      --tls-cert <certificate.pem> --tls-key <key.pem> \\",
          "      --host-firewall-allow '*,*,tcp,2222' \\",
          "      --host-firewall-allow '*,*,tcp,443'",
        ].join("\n"),
      );
      expect(result.stdout).not.toContain("sudo ");

      // Running it again over the installed folder updates it in place and leaves no work folder behind.
      release.files = await release.make("1.4.1", "stable");
      const again = await run(script, ["--dir", target], release.origin);
      expect(again.code).toBe(0);
      expect(again.stdout).toContain("--host-firewall-allow '*,*,tcp,22'");
      expect((await readdir(target)).sort()).toEqual([...INSTALLED_FILES].sort());
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.1\n");
    } finally {
      release.stop();
    }
  });
});

test("a bad signature or sum, or an untrusted pointer, is refused with nothing installed", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      const target = join(dir, "opt", "infraternal");
      const refused = async (args: string[], words: string): Promise<Run> => {
        const result = await run(script, [...args, "--dir", target], release.origin);
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain(words);
        expect(result.stderr).toContain("\n\n-> ");
        expect(result.stderr).not.toMatch(STYLED);
        expect(await absent(join(dir, "opt"))).toBe(true);
        return result;
      };
      const stable = async () => (release.files = await release.make("1.4.0", "stable"));

      // A signed list from another key.
      await stable();
      const other = await signer(dir);
      const sumsPath = join(dir, "other.SHA256SUMS");
      await writeFile(sumsPath, release.files.get("/releases/1.4.0/SHA256SUMS")!);
      release.files.set("/releases/1.4.0/SHA256SUMS.sig", await other.sign(sumsPath));
      await refused([], "The release signature could not be verified");

      // A file that does not match its signed digest.
      for (const [name, words] of [["infraternal", "The program's checksum"], ["infraternal-web.tar", "The web app's checksum"], ["VERSION", "VERSION file's checksum"]]) {
        await stable();
        release.files.set(`/releases/1.4.0/${name}`, "tampered\n");
        await refused([], words!);
      }

      // A release whose signed list has no web app is not a whole release.
      await stable();
      const noWeb = String(release.files.get("/releases/1.4.0/SHA256SUMS")).split("\n").filter((line) => !line.endsWith("infraternal-web.tar")).join("\n");
      const noWebPath = join(dir, "no-web.SHA256SUMS");
      await writeFile(noWebPath, noWeb);
      release.files.set("/releases/1.4.0/SHA256SUMS", noWeb);
      release.files.set("/releases/1.4.0/SHA256SUMS.sig", await release.key.sign(noWebPath));
      await refused([], "no signed download for this platform");

      // No composite signature: the download itself fails.
      await stable();
      release.files.delete("/releases/1.4.0/SHA256SUMS.csig");
      await refused([], "Could not download");

      // A cut-off composite signature: held to its one fixed length, nothing installed.
      await stable();
      release.files.set("/releases/1.4.0/SHA256SUMS.csig", Buffer.alloc(3372, "csig"));
      await refused([], "composite signature (SHA256SUMS.csig) is 3372 bytes, not 3373");

      // An empty stable channel never falls back to edge.
      release.files = await release.make("edge-20261129T050000Z", "edge");
      release.requested.length = 0;
      await refused([], "There is no stable release yet");
      expect(release.requested).toEqual(["/releases/channels/stable.json"]);

      // A stable pointer naming an edge build.
      release.files.set("/releases/channels/stable.json", JSON.stringify({ version: "edge-20261129T050000Z", channel: "stable" }));
      await refused([], "belongs to another channel");

      // An unsigned or edited pointer, and a redirect that drops the signature.
      await stable();
      const good = release.pointerSignatures.get("/releases/channels/stable.json")!;
      for (const signature of [undefined, `A${good.slice(1)}`]) {
        if (signature) release.pointerSignatures.set("/releases/channels/stable.json", signature);
        else release.pointerSignatures.delete("/releases/channels/stable.json");
        release.requested.length = 0;
        await refused([], "The channel pointer signature could not be verified");
        expect(release.requested).toEqual(["/releases/channels/stable.json"]);
      }
      release.pointerSignatures.set("/releases/channels/stable.json", good);
      release.files.set("/redirected-pointer", release.files.get("/releases/channels/stable.json")!);
      release.redirect = true;
      await refused([], "The channel pointer signature could not be verified");
      release.redirect = false;

      // A complete, correctly signed old release is still below the floor.
      for (const [version, channel] of [["0.0.9", "stable"], ["edge-20261128T235959Z", "edge"]] as const) {
        release.files = await release.make(version, channel);
        await refused(["--channel", channel], "older than the minimum");
      }

      // The edge channel is opt-in and works.
      release.files = await release.make("edge-20261129T050000Z", "edge");
      const edge = await run(script, ["--channel", "edge", "--dir", target], release.origin);
      expect(edge.code).toBe(0);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("edge-20261129T050000Z\n");
    } finally {
      release.stop();
    }
  });
  // Many whole installs, each with fresh ssh-keygen signing: about 4 s on an idle device, so bun's 5 s default flakes on a busy one (#1154).
}, 30_000);

test("only a missing folder or a release folder is installed into; anything else is refused before any write (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      release.files = await release.make("1.4.0", "stable");
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      const choose = "-> Choose a folder that does not exist yet, such as /opt/infraternal; the installer creates it\n";
      /** Lists a folder tree as `path:kind:content`, to prove a refusal changed nothing. */
      const snapshot = async (root: string): Promise<string[]> => {
        const out: string[] = [];
        const walk = async (path: string) => {
          const names = await readdir(path).catch(() => null);
          if (names === null) return void out.push(`${path}:unreadable`);
          for (const name of names.sort()) {
            const full = join(path, name);
            const info = await lstat(full);
            if (info.isDirectory()) {
              out.push(`${full}:dir:${info.mode & 0o7777}`);
              await walk(full);
            } else out.push(`${full}:${info.isSymbolicLink() ? "link" : "file"}:${info.isFile() ? await readFile(full, "utf8") : ""}`);
          }
        };
        await walk(root);
        return out;
      };
      const refusedAt = async (folder: string, words: string): Promise<void> => {
        const before = await snapshot(dir);
        release.requested.length = 0;
        const result = await run(script, ["--dir", folder], release.origin);
        expect(result.code).toBe(1);
        expect(result.stderr).toContain(words);
        expect(result.stderr.endsWith(choose)).toBe(true);
        expect(release.requested).toEqual([]);
        expect(await snapshot(dir)).toEqual(before);
      };
      const folder = async (name: string, files: Record<string, string> = {}): Promise<string> => {
        const path = join(dir, name);
        await mkdir(path, { mode: 0o755 });
        for (const [file, body] of Object.entries(files)) await writeFile(join(path, file), body, { mode: 0o644 });
        return path;
      };

      // A clean system-style folder, a partial release, or six files this installer did not write: the ownership
      // marker is required, so none of them is replaced.
      const unmarked = "was not installed by this installer (it has no infraternal-install-owner marker)";
      await refusedAt(await folder("empty"), unmarked);
      await refusedAt(await folder("version-only", { VERSION: "1.3.0\n" }), unmarked);
      await refusedAt(await folder("unmarked", Object.fromEntries(RELEASE_FILES.map((name) => [name, "theirs\n"]))), unmarked);
      await refusedAt(await folder("bin", { ls: "ls\n", infraternal: "old\n" }), "is not an infraternal release folder: it holds ls");
      // A release folder with one more file, or a hidden one.
      await refusedAt(await folder("extra", { VERSION: "1.3.0\n", "notes.txt": "x" }), "it holds notes.txt");
      await refusedAt(await folder("hidden", { VERSION: "1.3.0\n", ".keep": "" }), "it holds .keep");
      // A name made of two release names is not a release name: names match whole, not as part of a list.
      await refusedAt(await folder("joined", { VERSION: "1.3.0\n", "VERSION infraternal-web.tar": "" }), "it holds VERSION infraternal-web.tar");
      // A release name of the wrong kind: a folder named VERSION, a link named infraternal, a file others can write.
      const nested = await folder("nested", { infraternal: "old\n" });
      await mkdir(join(nested, "VERSION"), { mode: 0o755 });
      await refusedAt(nested, `${join(nested, "VERSION")} is not a plain release file only root can change`);
      const linked = await folder("linked", { VERSION: "1.3.0\n" });
      await symlink("/bin/sh", join(linked, "infraternal"));
      await refusedAt(linked, `${join(linked, "infraternal")} is not a plain release file only root can change`);
      const writable = await folder("writable", { VERSION: "1.3.0\n" });
      await chmod(join(writable, "VERSION"), 0o666);
      await refusedAt(writable, `${join(writable, "VERSION")} is not a plain release file only root can change`);
      // A release file with a second name elsewhere: replacing the folder would leave root's file changeable by
      // whoever holds the other name, so a hard link is refused like any file that is not the folder's own.
      const outside = join(dir, "outside-VERSION");
      await writeFile(outside, "1.3.0\n", { mode: 0o644 });
      const hardlinked = await folder("hardlinked", { infraternal: "old\n" });
      await link(outside, join(hardlinked, "VERSION"));
      await refusedAt(hardlinked, `${join(hardlinked, "VERSION")} is not a plain release file only root can change`);
      // A folder this run cannot read holds nothing it can vouch for.
      const closed = await folder("closed", { VERSION: "1.3.0\n" });
      await chmod(closed, 0o300);
      await refusedAt(closed, `Could not read ${closed}`);
      await chmod(closed, 0o755);

      // A release folder the installer wrote is updated in place.
      const target = join(dir, "opt", "infraternal");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      release.files = await release.make("1.4.1", "stable");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.1\n");
    } finally {
      release.stop();
    }
  });
  // Many whole installs, each with fresh ssh-keygen signing: about 4 s on an idle device, so bun's 5 s default flakes on a busy one (#1154).
}, 30_000);

test("an install switches the whole folder under a lock, and survives being stopped between steps (#1055, P7)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      const script = await standIn(join(dir, "install.sh"), line);
      const opt = join(dir, "opt");
      const target = join(opt, "infraternal");
      const lock = join(dir, "global-install.lock");
      const installed = async (version: string): Promise<void> => {
        expect((await readdir(target)).sort()).toEqual([...INSTALLED_FILES].sort());
        const marker = await lstat(join(target, INSTALL_MARKER));
        expect(marker.isFile()).toBe(true);
        expect(marker.nlink).toBe(1);
        expect(marker.uid).toBe(process.getuid!());
        for (const name of RELEASE_FILES) {
          expect(await readFile(join(target, name))).toEqual(Buffer.from(release.files.get(`/releases/${version}/${name}`)!));
        }
      };
      /** The one staging folder a stopped run left beside the install folder. */
      const leftStage = async (): Promise<string> => {
        const stages = (await readdir(opt)).filter((name) => name.startsWith(".infraternal.stage."));
        expect(stages.length).toBe(1);
        return join(opt, stages[0]!);
      };
      /** Serves `version` as the stable release; making it again also signs the pointer for it. */
      const serve = async (version: string) => (release.files = await release.make(version, "stable"));
      await serve("1.4.0");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);

      // Killed outright between the two renames: no trap runs. The old release waits as old/ in the run's own marked
      // staging, and the lock stays.
      await serve("1.4.1");
      const killed = await standIn(join(dir, "killed.sh"), line, process.getuid!(), [[": between-switch-renames", "kill -KILL $$"]]);
      const stopped = await run(killed, ["--dir", target], release.origin);
      expect(stopped.code).toBe(1);
      expect(stopped.stderr).toContain(`Could not install into ${target} as root`);
      expect(await absent(target)).toBe(true);
      const stage = await leftStage();
      expect(await readFile(join(stage, "old", "VERSION"), "utf8")).toBe("1.4.0\n");
      expect((await lstat(lock)).isDirectory()).toBe(true);

      // The next run refuses while the lock is there, says how to clear it, and changes nothing.
      const blocked = await run(script, ["--dir", target], release.origin);
      expect(blocked.code).toBe(1);
      expect(blocked.stderr).toContain(`Another install is running, or one was stopped before it finished\n\n-> If no installer is running, remove ${lock} (sudo rmdir ${lock}),\n   then run the installer again\n`);
      expect(await absent(target)).toBe(true);
      expect(await readFile(join(stage, "old", "VERSION"), "utf8")).toBe("1.4.0\n");

      // Once the lock is cleared, the next run puts the old release back first, says so, then installs.
      await rm(lock, { recursive: true });
      const recovered = await run(script, ["--dir", target], release.origin);
      expect(recovered.code).toBe(0);
      expect(recovered.stderr).toContain(`-> Restored ${target}, which an install stopped while it switched releases\n`);
      await installed("1.4.1");
      expect((await readdir(opt)).sort()).toEqual(["infraternal"]);

      // An error between the renames: the trap puts the old release back and removes the lock and the staging.
      await serve("1.4.0");
      const failing = await standIn(join(dir, "failing.sh"), line, process.getuid!(), [[": between-switch-renames", "false"]]);
      const failed = await run(failing, ["--dir", target], release.origin);
      expect(failed.code).toBe(1);
      expect(failed.stdout).toContain("Verified infraternal 1.4.0 (stable)");
      expect(failed.stderr).toContain(`Could not install into ${target} as root`);
      await serve("1.4.1");
      await installed("1.4.1");
      expect((await readdir(opt)).sort()).toEqual(["infraternal"]);

      // Killed after the switch, before the trap cleared the staging: the new release is in place, the old one waits in
      // the marked staging, and the next run (once the lock is cleared) removes it and installs.
      await serve("1.4.0");
      const killedAfter = await standIn(join(dir, "killed-after.sh"), line, process.getuid!(), [["  switching=0 published=1\n", "  switching=0 published=1\n  kill -KILL $$\n"]]);
      expect((await run(killedAfter, ["--dir", target], release.origin)).code).toBe(1);
      await installed("1.4.0");
      expect(await readFile(join(await leftStage(), "old", "VERSION"), "utf8")).toBe("1.4.1\n");
      await rm(lock, { recursive: true });
      await serve("1.4.1");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      await installed("1.4.1");
      expect((await readdir(opt)).sort()).toEqual(["infraternal"]);

      // Another install holding the lock: refused, nothing changed.
      await mkdir(lock, { mode: 0o700 });
      await serve("1.4.0");
      const busy = await run(script, ["--dir", target], release.origin);
      expect(busy.code).toBe(1);
      expect(busy.stderr).toContain(`Another install is running`);
      await serve("1.4.1");
      await installed("1.4.1");
      await rm(lock, { recursive: true });

      // A folder beside the install folder named like an old release is never taken. --dir /opt/infraternal.previous
      // is an install of its own, and a legacy .previous holding only VERSION may be anyone's: it stays exactly as it
      // was, through a successful install and through a failed download.
      const previous = `${target}.previous`;
      await mkdir(previous, { mode: 0o755 });
      await writeFile(join(previous, "VERSION"), "1.0.0\n", { mode: 0o644 });
      await serve("1.4.2");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      await installed("1.4.2");
      expect(await readdir(previous)).toEqual(["VERSION"]);
      expect(await readFile(join(previous, "VERSION"), "utf8")).toBe("1.0.0\n");
      const bad = await release.make("1.4.2", "stable");
      bad.set("/releases/1.4.2/infraternal", "#!/bin/sh\necho changed\n");
      release.files = bad;
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(1);
      expect(await readdir(previous)).toEqual(["VERSION"]);
      expect(await readFile(join(previous, "VERSION"), "utf8")).toBe("1.0.0\n");
      // The same for a complete folder under that name: it may be another install's release.
      for (const name of RELEASE_FILES) await writeFile(join(previous, name), "theirs\n", { mode: 0o644 });
      await serve("1.4.3");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      await installed("1.4.3");
      expect((await readdir(previous)).sort()).toEqual([...RELEASE_FILES].sort());
      for (const name of RELEASE_FILES) expect(await readFile(join(previous, name), "utf8")).toBe("theirs\n");
      // And a stopped switch with that folder beside it puts back the installer's own old release, not that one.
      await serve("1.4.4");
      expect((await run(killed, ["--dir", target], release.origin)).code).toBe(1);
      await rm(lock, { recursive: true });
      const restoredOwn = await run(script, ["--dir", target], release.origin);
      expect(restoredOwn.code).toBe(0);
      expect(restoredOwn.stderr).toContain(`-> Restored ${target}`);
      await installed("1.4.4");
      for (const name of RELEASE_FILES) expect(await readFile(join(previous, name), "utf8")).toBe("theirs\n");
      // The name is a legal --dir, but the six "theirs" files were not written by this installer: it refuses without
      // an adoption flag, keeps every file, and leaves the target alone.
      await serve("1.4.5");
      const ownPrevious = await run(script, ["--dir", previous], release.origin);
      expect(ownPrevious.code).toBe(1);
      expect(ownPrevious.stderr).toContain(`${previous} was not installed by this installer (it has no infraternal-install-owner marker)\n`);
      expect(ownPrevious.stderr).toContain("-> Choose a folder that does not exist yet");
      expect((await readdir(previous)).sort()).toEqual([...RELEASE_FILES].sort());
      for (const name of RELEASE_FILES) expect(await readFile(join(previous, name), "utf8")).toBe("theirs\n");
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.4\n");
      await rm(previous, { recursive: true });

      // An old release that is no longer whole, with nothing in place: there is nothing to put back, so the install
      // refuses, keeps the staging as it is and says how to clear it.
      await serve("1.4.6");
      expect((await run(killed, ["--dir", target], release.origin)).code).toBe(1);
      await rm(lock, { recursive: true });
      const torn = await leftStage();
      await rm(join(torn, "old", "SHA256SUMS.csig"));
      const nothingBack = await run(script, ["--dir", target], release.origin);
      expect(nothingBack.code).toBe(1);
      expect(nothingBack.stderr).toContain(`${target} is missing and the release an install was switching from, in ${torn}/old, is not whole\n`);
      expect(nothingBack.stderr).toContain(`-> Look at ${torn}, then remove it (sudo rm -r ${torn}) and run the installer again\n`);
      expect((await readdir(join(torn, "old"))).sort()).toEqual(INSTALLED_FILES.filter((name) => name !== "SHA256SUMS.csig").sort());
      await rm(torn, { recursive: true });
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      await installed("1.4.6");
    } finally {
      release.stop();
    }
  });
}, 30_000);

test("a missing lock folder or non-folder lock is reported plainly, not as another install (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      release.files = await release.make("1.4.0", "stable");
      const target = join(dir, "opt", "infraternal");
      const testLock = `lock='${join(dir, "global-install.lock")}'`;
      const missingParent = join(dir, "no-run");
      const missingLock = join(missingParent, "infraternal-install.lock");
      const missingScript = await standIn(join(dir, "missing-run.sh"), line, process.getuid!(), [
        [testLock, `lock='${missingLock}'`],
      ]);
      const missing = await run(
        missingScript,
        ["--root-install", "0", "0", "0", "0", "", "stable", target, release.origin],
        release.origin,
      );
      expect(missing.code).toBe(3);
      expect(missing.stderr).toContain(`The install lock folder ${missingParent} is missing or is not a folder\n`);
      expect(missing.stderr).not.toContain("Another install is running");

      const blocker = join(dir, "blocked.lock");
      await writeFile(blocker, "not a folder\n");
      const blockedScript = await standIn(join(dir, "blocked-lock.sh"), line, process.getuid!(), [
        [testLock, `lock='${blocker}'`],
      ]);
      const blocked = await run(
        blockedScript,
        ["--root-install", "0", "0", "0", "0", "", "stable", target, release.origin],
        release.origin,
      );
      expect(blocked.code).toBe(3);
      expect(blocked.stderr).toContain(`Could not create the install lock ${blocker}\n`);
      expect(blocked.stderr).not.toContain("Another install is running");
      expect(await absent(target)).toBe(true);
    } finally {
      release.stop();
    }
  });
});

test("installs into outer and outer/child serialize, so the parent never deletes the child (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      release.files = await release.make("1.4.0", "stable");
      const outer = join(dir, "opt", "outer");
      const child = join(outer, "child");
      // The child runs inside the parent's root step, after the parent holds the global lock and has validated
      // outer absent. It must be refused there instead of creating outer/child for the parent to move away and delete.
      const childScript = await standIn(join(dir, "child.sh"), line);
      const childRc = join(dir, "child.rc");
      const childOut = join(dir, "child.out");
      const childErr = join(dir, "child.err");
      const inject = `    mkdir -- "$release_dir"\n    child_status=0; sh '${childScript}' --dir '${child}' > '${childOut}' 2> '${childErr}' || child_status=$?; printf '%s\\n' "$child_status" > '${childRc}'\n`;
      const parentScript = await standIn(join(dir, "parent.sh"), line, process.getuid!(), [['    mkdir -- "$release_dir"\n', inject]]);
      const parent = await run(parentScript, ["--dir", outer], release.origin);
      expect(parent.code).toBe(0);
      expect(await readFile(join(outer, "VERSION"), "utf8")).toBe("1.4.0\n");
      expect((await readFile(childRc, "utf8")).trim()).toBe("1");
      expect(await readFile(childErr, "utf8")).toContain("Another install is running");
      expect(await absent(child)).toBe(true);
    } finally {
      release.stop();
    }
  });
});

test("an install refuses a folder that appeared while it was downloading, and keeps it (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      release.files = await release.make("1.4.0", "stable");
      const target = join(dir, "opt", "infraternal");
      // The folder appears after the root step validated the destination absent and before it publishes.
      const inject = `    mkdir -- "$release_dir"\n    mkdir -- '${target}'\n    printf 'mine\\n' > '${join(target, "keep")}'\n`;
      const script = await standIn(join(dir, "appeared.sh"), line, process.getuid!(), [['    mkdir -- "$release_dir"\n', inject]]);
      const result = await run(script, ["--dir", target], release.origin);
      expect(result.code).toBe(1);
      expect(result.stderr).toContain(`${target} appeared while the installer was running; nothing was replaced\n`);
      expect(await readFile(join(target, "keep"), "utf8")).toBe("mine\n");
      expect(await absent(join(target, "VERSION"))).toBe(true);
    } finally {
      release.stop();
    }
  });
});

test("an install refuses an existing marked release replaced while it downloads, and keeps it (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      const script = await standIn(join(dir, "install.sh"), line);
      const target = join(dir, "opt", "infraternal");
      release.files = await release.make("1.4.0", "stable");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      // A different complete marked release folder, to swap in while 1.4.1 downloads.
      const replacement = join(dir, "replacement");
      await mkdir(replacement, { mode: 0o755 });
      for (const name of RELEASE_FILES) await writeFile(join(replacement, name), "replacement\n", { mode: 0o644 });
      await writeFile(join(replacement, INSTALL_MARKER), "", { mode: 0o644 });
      const savedOld = join(dir, "saved-old");
      const inject = `    mkdir -- "$release_dir"\n    mv -- '${target}' '${savedOld}'\n    mv -- '${replacement}' '${target}'\n`;
      const swapped = await standIn(join(dir, "swapped-target.sh"), line, process.getuid!(), [['    mkdir -- "$release_dir"\n', inject]]);
      release.files = await release.make("1.4.1", "stable");
      const result = await run(swapped, ["--dir", target], release.origin);
      expect(result.code).toBe(1);
      expect(result.stderr).toContain(`${target} changed while the installer was running; nothing was replaced\n`);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("replacement\n");
      expect(await readFile(join(target, INSTALL_MARKER), "utf8")).toBe("");
      expect(await readFile(join(savedOld, "VERSION"), "utf8")).toBe("1.4.0\n");
    } finally {
      release.stop();
    }
  });
});

test("a failed rollback keeps the marked staging with old, and the next run restores it (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const line = release.key.allowedSignersLine;
      const opt = join(dir, "opt");
      const target = join(opt, "infraternal");
      const script = await standIn(join(dir, "install.sh"), line);
      release.files = await release.make("1.4.0", "stable");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      // Both moves fail after the old release moved to staging/old: the publish and the put-back.
      const stuck = await standIn(join(dir, "stuck.sh"), line, process.getuid!(), [
        [": between-switch-renames", ": between-switch-renames\n  mv() { return 1; }"],
      ]);
      release.files = await release.make("1.4.1", "stable");
      const failed = await run(stuck, ["--root-install", "0", "0", "0", "0", "", "stable", target, release.origin], release.origin);
      expect(failed.code).toBe(3);
      expect(failed.stderr).not.toContain("Could not install into");
      const stages = (await readdir(opt)).filter((name) => name.startsWith(".infraternal.stage."));
      expect(stages.length).toBe(1);
      const kept = join(opt, stages[0]!);
      expect(await readFile(join(kept, "old", "VERSION"), "utf8")).toBe("1.4.0\n");
      expect(await readdir(kept)).toContain("infraternal-install-stage");
      expect(failed.stderr).toContain(`Could not put the old release back in ${target}; it is kept in ${kept}/old\n`);
      expect(failed.stderr).toContain(`Run the installer again to restore it, or remove ${kept} (sudo rm -r ${kept})\n`);
      expect(await absent(target)).toBe(true);
      expect(await absent(join(dir, "global-install.lock"))).toBe(true);

      // Retry: the staged old release is restored before the next download fails, so it stays installed.
      const bad = await release.make("1.4.1", "stable");
      bad.set("/releases/1.4.1/infraternal", "#!/bin/sh\necho changed\n");
      release.files = bad;
      const retry = await run(script, ["--dir", target], release.origin);
      expect(retry.code).toBe(1);
      expect(retry.stderr).toContain(`-> Restored ${target}, which an install stopped while it switched releases\n`);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.0\n");
      expect((await readdir(opt)).sort()).toEqual(["infraternal"]);
    } finally {
      release.stop();
    }
  });
});

test("only staging this installer made is cleared; other folders with a similar name survive success and failure (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      const opt = join(dir, "opt");
      const target = join(opt, "infraternal");
      release.files = await release.make("1.4.0", "stable");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      /** Lays out the neighbours: one real leftover staging folder and four that are not the installer's. */
      const neighbours = async (): Promise<void> => {
        const stale = join(opt, ".infraternal.stage.Stale1");
        await mkdir(stale, { mode: 0o700 });
        await writeFile(join(stale, "infraternal-install-stage"), "", { mode: 0o600 });
        await mkdir(join(stale, "release"));
        // No marker; the marker as a folder; marked but open to others; and a link to a marked folder.
        await mkdir(join(opt, ".infraternal.stage.backup"), { mode: 0o700 });
        await writeFile(join(opt, ".infraternal.stage.backup", "keep"), "mine");
        // Six-character suffixes so the exact generated-suffix filter passes and each guard is exercised.
        await mkdir(join(opt, ".infraternal.stage.markd1", "infraternal-install-stage"), { recursive: true, mode: 0o700 });
        await chmod(join(opt, ".infraternal.stage.markd1"), 0o700);
        await mkdir(join(opt, ".infraternal.stage.open12"), { mode: 0o700 });
        await writeFile(join(opt, ".infraternal.stage.open12", "infraternal-install-stage"), "");
        await chmod(join(opt, ".infraternal.stage.open12"), 0o750);
        const marked = join(dir, "marked");
        await mkdir(marked, { mode: 0o700 });
        await writeFile(join(marked, "infraternal-install-stage"), "");
        await symlink(marked, join(opt, ".infraternal.stage.link99"));
      };
      const survivors = [".infraternal.stage.backup", ".infraternal.stage.link99", ".infraternal.stage.markd1", ".infraternal.stage.open12", "infraternal"];

      await neighbours();
      release.files = await release.make("1.4.1", "stable");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      expect((await readdir(opt)).sort()).toEqual(survivors);
      expect(await readFile(join(opt, ".infraternal.stage.backup", "keep"), "utf8")).toBe("mine");
      expect(await readdir(join(dir, "marked"))).toEqual(["infraternal-install-stage"]);

      // A failed install (a program that does not match the signed list) leaves them alone too.
      await rm(join(dir, "marked"), { recursive: true });
      for (const name of survivors.filter((name) => name !== "infraternal")) await rm(join(opt, name), { recursive: true, force: true });
      await neighbours();
      const bad = await release.make("1.4.2", "stable");
      bad.set("/releases/1.4.2/infraternal", "#!/bin/sh\necho changed\n");
      release.files = bad;
      const failed = await run(script, ["--dir", target], release.origin);
      expect(failed.code).toBe(1);
      expect(failed.stderr).toContain("The program's checksum does not match the signed list");
      expect((await readdir(opt)).sort()).toEqual(survivors);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.1\n");

      // Another install folder whose name starts with this one's: opt/infraternal.stage.bar has its own lock and its
      // own staging, .infraternal.stage.bar.stage.XXXXXX, marked as the installer's. An install into opt/infraternal
      // must not take that for its own leftover, even while the other install holds its lock.
      release.files = await release.make("1.4.3", "stable");
      const otherLock = join(opt, "infraternal.stage.bar.lock");
      await mkdir(otherLock, { mode: 0o700 });
      const otherStage = join(opt, ".infraternal.stage.bar.stage.Ab12Cd");
      await mkdir(join(otherStage, "release"), { recursive: true, mode: 0o700 });
      await chmod(otherStage, 0o700);
      await writeFile(join(otherStage, "infraternal-install-stage"), "", { mode: 0o600 });
      await writeFile(join(otherStage, "release", "VERSION"), "9.9.9\n");
      expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
      expect(await readFile(join(otherStage, "release", "VERSION"), "utf8")).toBe("9.9.9\n");
      expect((await lstat(otherLock)).isDirectory()).toBe(true);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.3\n");

      // A leftover staging folder that cannot be cleared at once (here a folder inside it this account may not empty)
      // keeps its marker, so the install goes on and a later run clears the rest. Root can always remove it; the test
      // account cannot, which stands in for a removal that stops part way.
      if (process.getuid!() !== 0) {
        const stuck = join(opt, ".infraternal.stage.Stuck1");
        await mkdir(join(stuck, "release"), { recursive: true, mode: 0o700 });
        await chmod(stuck, 0o700);
        await writeFile(join(stuck, "infraternal-install-stage"), "", { mode: 0o600 });
        await writeFile(join(stuck, "release", "infraternal"), "partial");
        await chmod(join(stuck, "release"), 0o500);
        release.files = await release.make("1.4.4", "stable");
        const blocked = await run(script, ["--dir", target], release.origin);
        expect(blocked.code).toBe(0);
        expect(blocked.stderr).toContain(`-> Could not remove ${stuck}; the next install tries again\n`);
        expect(await readdir(stuck)).toContain("infraternal-install-stage");
        await chmod(join(stuck, "release"), 0o700);
        release.files = await release.make("1.4.5", "stable");
        expect((await run(script, ["--dir", target], release.origin)).code).toBe(0);
        expect(await absent(stuck)).toBe(true);
      }
    } finally {
      release.stop();
    }
  });
  // Many whole installs, each with fresh ssh-keygen signing: about 4 s on an idle device, so bun's 5 s default flakes on a busy one (#1154).
}, 30_000);

test("root trusts nothing the person's run downloaded, and checks its own downloads (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const target = join(dir, "opt", "infraternal");
      // The test account counts as root, so a run goes straight to the root step; this edit keeps the person's
      // quick checks in front of it, as a run through sudo has them.
      const personFirst: [string, string] = [ROOT_DISPATCH, "  if false; then"];
      const good = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine, process.getuid!(), [personFirst]);
      release.files = await release.make("1.4.0", "stable");
      expect((await run(good, ["--dir", target], release.origin)).code).toBe(0);

      // The release changes between the person's check and root's downloads: the person's run sees a good 1.4.1, root
      // gets a program that does not match the signed list, refuses it, and the installed 1.4.0 stays as it was.
      const genuine = await release.make("1.4.1", "stable");
      release.files = genuine;
      let pointerReads = 0;
      release.onRequest = (pathname) => {
        if (pathname === "/releases/channels/stable.json" && ++pointerReads === 2) {
          const swapped = new Map(genuine);
          swapped.set("/releases/1.4.1/infraternal", "#!/bin/sh\necho swapped\n");
          release.files = swapped;
        }
      };
      const refused = await run(good, ["--dir", target], release.origin);
      expect(pointerReads).toBe(2);
      expect(refused.code).not.toBe(0);
      expect(refused.stderr).toContain("The program's checksum does not match the signed list");
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.0\n");
      expect(await readFile(join(target, "infraternal"), "utf8")).toBe("#!/bin/sh\necho infraternal 1.4.0\n");
      release.onRequest = () => {};

      // Everything the person's run downloaded is replaced with a forged release right before root starts. Root never
      // reads it: the installed files are the genuine 1.4.1 from the release origin.
      release.files = genuine;
      const forge = [
        'for f in "$staging"/*; do printf forged > "$f"; done',
        'printf "%s\\n" "0000000000000000000000000000000000000000000000000000000000000000  infraternal" > "$staging/SHA256SUMS"',
        'printf forged > "$staging/infraternal"',
        `printf ran > '${join(dir, "forge-ran")}'`,
      ].join("; ");
      const tampering = await standIn(join(dir, "tamper.sh"), release.key.allowedSignersLine, process.getuid!(), [personFirst, [": person-checks-done", forge]]);
      const result = await run(tampering, ["--dir", target], release.origin);
      expect(result.stderr).toBe("Using release origin: " + release.origin + "\n-> Downloading infraternal 1.4.1 for Linux x86-64...\n");
      expect(result.code).toBe(0);
      expect(await readFile(join(dir, "forge-ran"), "utf8")).toBe("ran");
      for (const name of RELEASE_FILES) {
        expect(await readFile(join(target, name))).toEqual(Buffer.from(genuine.get(`/releases/1.4.1/${name}`)!));
      }
      // Root's private staging sits beside the install folder and is gone afterwards.
      expect((await readdir(join(dir, "opt"))).sort()).toEqual(["infraternal"]);
    } finally {
      release.stop();
    }
  });
});

test("run as root directly, the installer never uses the inherited TMPDIR and reads the pointer once (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const target = join(dir, "opt", "infraternal");
      // Run as root directly: no quick checks as the person, so nothing is fetched into the inherited TMPDIR (which
      // another account may control) and the pointer is read once, by the root step. A TMPDIR that cannot be used
      // at all proves it is never touched.
      const direct = await standIn(join(dir, "direct.sh"), release.key.allowedSignersLine);
      release.files = await release.make("1.4.2", "stable");
      release.requested.length = 0;
      const unusable = join(dir, "not-a-folder");
      await writeFile(unusable, "");
      const asRoot = await run(direct, ["--dir", target], release.origin, { TMPDIR: unusable });
      expect(asRoot.code).toBe(0);
      expect(release.requested.filter((path) => path === "/releases/channels/stable.json")).toEqual(["/releases/channels/stable.json"]);
      expect(await readFile(join(target, "VERSION"), "utf8")).toBe("1.4.2\n");
    } finally {
      release.stop();
    }
  });
});

test("the person's run cleans only its private staging, even if the folder becomes a link (#1055)", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const keep = join(dir, "keep");
      await mkdir(keep, { mode: 0o755 });
      await writeFile(join(keep, "keep"), "mine\n", { mode: 0o644 });
      const inherited = join(dir, "inherited-tmp");
      await mkdir(inherited, { mode: 0o700 });
      const record = join(dir, "staging-path");
      const personFirst: [string, string] = [ROOT_DISPATCH, "  if false; then"];
      const swapped: [string, string] = [
        ": person-checks-done",
        `printf '%s\\n' "$staging" > '${record}'; rm -rf -- "$staging"; ln -s '${keep}' "$staging"; : person-checks-done`,
      ];
      const script = await standIn(join(dir, "swapped.sh"), release.key.allowedSignersLine, process.getuid!(), [personFirst, swapped]);
      release.files = await release.make("1.4.0", "stable");
      const result = await run(script, ["--dir", join(dir, "opt", "infraternal")], release.origin, { TMPDIR: inherited });
      expect(result.code).toBe(0);
      expect(await readFile(join(keep, "keep"), "utf8")).toBe("mine\n");
      expect(await readdir(inherited)).toEqual([]);
      const staged = (await readFile(record, "utf8")).trim();
      expect(staged.startsWith("/tmp/infraternal-install.")).toBe(true);
      expect((await lstat(staged)).isSymbolicLink()).toBe(true);
      await rm(staged, { force: true });
    } finally {
      release.stop();
    }
  });
});

test("no file of the installer is made under the inherited TMPDIR when it runs as root (#1055)", async () => {
  // strace shows every file the installer and its children open; without it there is nothing to watch.
  const strace = ["/usr/bin/strace", "/bin/strace"].find((path) => existsSync(path));
  if (!strace) return console.warn("strace not found: skipping the TMPDIR trace");
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      release.files = await release.make("1.4.0", "stable");
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      // A TMPDIR the installer could use: a shell would put its program text or the keys in a temporary file here.
      const tmp = join(dir, "inherited-tmp");
      await mkdir(tmp, { mode: 0o700 });
      const trace = join(dir, "trace.txt");
      const env = runEnv(release.origin, { TMPDIR: tmp });
      // Whether a shell spills a here-document to a file depends on how much pipe buffer the account has left: once its
      // quota is used up, new pipes get one page. Holding many pipes open makes that state, so the trace sees what a
      // busy account would.
      const holdPipes = [
        "import os, resource, subprocess, sys",
        "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)",
        "resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))",
        "held = []",
        "try:",
        "    for _ in range(1100): held.append(os.pipe())",
        "except OSError:",
        "    pass",
        "sys.exit(subprocess.call(sys.argv[1:], close_fds=True))",
      ].join("\n");
      const proc = Bun.spawn(["python3", "-I", "-c", holdPipes, strace, "-f", "-qq", "-e", "trace=openat,open,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat", "-o", trace, "sh", script, "--dir", join(dir, "opt", "infraternal")], { env, stdout: "pipe", stderr: "pipe" });
      expect(await proc.exited).toBe(0);
      const touched = (await readFile(trace, "utf8")).split("\n").filter((line) => line.includes(tmp));
      expect(touched).toEqual([]);
      expect(await readdir(tmp)).toEqual([]);
    } finally {
      release.stop();
    }
  });
});

test("a folder another account could change is refused before anything is downloaded", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      release.files = await release.make("1.4.0", "stable");
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      const refused = async (path: string, words: string, which = script, next = "-> Pass --dir with"): Promise<void> => {
        release.requested.length = 0;
        const result = await run(which, ["--dir", path], release.origin);
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain(words);
        expect(result.stderr).toContain(next);
        expect(release.requested).toEqual([]);
      };

      // Production's rule: a folder a normal account owns, as an unpacked download in a home folder would be (#1055 B1).
      const production = await standIn(join(dir, "production.sh"), release.key.allowedSignersLine, 0);
      if (process.getuid!() !== 0) {
        await refused(join(dir, "opt", "infraternal"), "can be changed by an account other than root", production);
        expect(await absent(join(dir, "opt"))).toBe(true);
      }

      // A group-writable install folder, and a folder above it that others can write without the sticky bit.
      const open = join(dir, "open");
      await mkdir(open, { mode: 0o755 });
      await chmod(open, 0o775);
      await refused(open, `${open} can be changed by an account other than root`);
      await chmod(open, 0o777);
      await refused(join(open, "infraternal"), `${open} can be changed by an account other than root`);
      await chmod(open, 0o1777);
      await refused(open, `${open} can be changed by an account other than root`);
      // A sticky folder others can write, such as /tmp, as the install folder's parent: root would make its lock,
      // staging and old release there, and another account could put its own folder at the install path between
      // the switch's renames. Refused before any write.
      await refused(join(open, "infraternal"), `${open} can be changed by an account other than root`);
      expect(await readdir(open)).toEqual([]);

      // A link on the way, and a writable file already inside.
      const real = join(dir, "real");
      await mkdir(real, { mode: 0o755 });
      await symlink(real, join(dir, "link"));
      await refused(join(dir, "link", "infraternal"), "is not a folder (it is a symbolic link)");
      await refused(join(dir, "link"), "is not a folder (it is a symbolic link)");

      // Not an absolute path of plain names. The last one is a hidden part in the middle of a real, writable scratch
      // path, as a TMPDIR under $HOME/.t would give: the scratch base itself has no hidden part, so only `.x` is
      // refused, and nothing is made under it.
      const hiddenMiddle = join(dir, ".x", "opt");
      for (const bad of ["relative/infraternal", "/opt/../tmp/infraternal", "/opt/infraternal/", "/", "/opt/in fraternal", "/opt/.hidden", hiddenMiddle]) {
        release.requested.length = 0;
        const result = await run(script, ["--dir", bad], release.origin);
        expect(result.code).not.toBe(0);
        expect(result.stderr).toContain("The install folder must be an absolute path of plain names");
        expect(release.requested).toEqual([]);
      }
      expect(await absent(join(dir, ".x"))).toBe(true);
    } finally {
      release.stop();
    }
  });
});

test("a capable terminal gets the marks; NO_COLOR, TERM=dumb and a plain locale get ASCII", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      const script = await standIn(join(dir, "install.sh"), release.key.allowedSignersLine);
      release.files = await release.make("1.4.0", "stable");
      const target = join(dir, "opt", "infraternal");
      const evidence = process.env.INSTALL_EVIDENCE_DIR;
      const save = async (name: string, text: string) => {
        if (evidence) await writeFile(join(evidence, name), text);
      };

      const styled = await runOnTerminal(script, ["--dir", target], release.origin, { CI: undefined, NO_COLOR: undefined });
      expect(styled.code).toBe(0);
      expect(styled.stdout).toContain("✓");
      expect(styled.stdout).toContain("→");
      expect(styled.stdout).toContain("\x1b[1m");
      expect(styled.stdout).not.toContain("->");
      await save("terminal-utf8.txt", styled.stdout);

      // Without truecolor the background picks the palette: a COLORFGBG ending in 7 or 15 is light
      // and gets the normal colors, any other or none the bright ones. The root step uses the
      // person's choice: sudo drops COLORFGBG, so it travels with the other style flags.
      for (const [name, colorfgbg, palette, other] of [
        ["light", "0;15", "\x1b[32m✓", "\x1b[92m"],
        ["light-07", "0;default;07", "\x1b[32m✓", "\x1b[92m"],
        ["dark", "15;0", "\x1b[92m✓", "\x1b[32m"],
        ["unknown", undefined, "\x1b[92m✓", "\x1b[32m"],
      ] as const) {
        const colored = await runOnTerminal(script, ["--dir", target], release.origin, {
          CI: undefined,
          NO_COLOR: undefined,
          COLORTERM: undefined,
          COLORFGBG: colorfgbg,
        });
        expect(colored.code).toBe(0);
        expect(colored.stdout).toContain(`${palette}\x1b[0m \x1b[1mInstalled infraternal 1.4.0 in ${target}`);
        expect(colored.stdout).not.toContain(other);
        await save(`terminal-utf8-${name}.txt`, colored.stdout);
      }

      for (const [name, extra] of [
        ["no-color", { NO_COLOR: "1" }],
        ["term-dumb", { TERM: "dumb" }],
        // LC_ALL, because the terminal helper's Python would coerce a bare C LANG to C.UTF-8 for its child (PEP 538).
        ["locale-c", { LC_ALL: "C" }],
      ] as const) {
        const plain = await runOnTerminal(script, ["--dir", target], release.origin, { CI: undefined, ...extra });
        expect(plain.code).toBe(0);
        expect(plain.stdout).not.toMatch(STYLED);
        expect(plain.stdout).toContain("-> Set up the server with this command.");
        expect(plain.stdout).toContain("-> Downloading infraternal 1.4.0 for Linux x86-64...");
        await save(`terminal-${name}.txt`, plain.stdout);
      }

      // A failure: `✗` and `→` on a terminal, the bare words and `->` without one.
      const bad = await standIn(join(dir, "bad.sh"), release.key.allowedSignersLine, 0);
      if (process.getuid!() !== 0) {
        const failed = await runOnTerminal(bad, ["--dir", target], release.origin, { CI: undefined });
        expect(failed.code).not.toBe(0);
        expect(failed.stdout).toContain("✗");
        expect(failed.stdout).toMatch(/→(\x1b\[0m)? Pass --dir with/);
        await save("terminal-utf8-refused.txt", failed.stdout);
        const plainFailed = await runOnTerminal(bad, ["--dir", target], release.origin, { CI: undefined, NO_COLOR: "1" });
        expect(plainFailed.stdout).not.toMatch(STYLED);
        expect(plainFailed.stdout).toContain("-> Pass --dir with");
        await save("terminal-no-color-refused.txt", plainFailed.stdout);
      }
      const piped = await run(script, ["--dir", target], release.origin);
      await save("pipe.txt", `stdout:\n${piped.stdout}\nstderr:\n${piped.stderr}`);
    } finally {
      release.stop();
    }
  });
  // Nine runs on a terminal, each a whole install.
}, 30_000);

test("any device but Linux x86-64 is refused, naming the one supported platform, before any download", async () => {
  await scratch(async (dir) => {
    const release = await releaseServer(dir);
    try {
      release.files = await release.make("1.4.0", "stable");
      const linux = await standIn(join(dir, "linux.sh"), release.key.allowedSignersLine);
      for (const [os, arch] of [["Linux", "aarch64"], ["FreeBSD", "x86_64"]]) {
        const script = join(dir, `${os}-${arch}.sh`);
        await writeFile(script, (await readFile(linux, "utf8")).replace("os=Linux", `os=${os}`).replace("arch=x86_64", `arch=${arch}`));
        release.requested.length = 0;
        const result = await run(script, [], release.origin);
        expect(result.code).toBe(1);
        expect(result.stderr).toContain(`This device is ${os} ${arch}; the server runs only on Linux x86-64 (x86_64)\n\n-> Run the installer on a Linux x86-64 device\n`);
        expect(release.requested).toEqual([]);
      }
    } finally {
      release.stop();
    }
  });
});

test("every option in the printed server init line is one server init accepts", async () => {
  const script = await readFile(INSTALL_SCRIPT, "utf8");
  const line = script.match(/init_line="\$\{as_root\}\$dir\/infraternal server init([\s\S]*?)'"\n/);
  expect(line).not.toBeNull();
  const printed = [...line![1]!.matchAll(/--([a-z][a-z-]*)/g)].map((match) => match[1]!);
  const hints = [...script.matchAll(/say_next 1 "([^"]*)"/g)].flatMap((match) => [...match[1]!.matchAll(/--([a-z][a-z-]*)/g)].map((m) => m[1]!));

  // The init action takes the shared server fields plus its own; each is `--name` with `-` for `_`.
  const cli = await readFile(SERVER_CLI, "utf8");
  const fields = (name: string): string[] => {
    const start = cli.indexOf(`fn ${name}()`);
    expect(start).toBeGreaterThan(-1);
    const body = cli.slice(start, cli.indexOf("\n}\n", start));
    return [...body.matchAll(/\(\s*"([a-z_]+)"\.to_owned\(\),\s*JsonSchema::/g)].map((match) => match[1]!.replaceAll("_", "-"));
  };
  const accepted = new Set([...fields("server_input_fields"), ...fields("server_init_action")]);
  for (const option of [...printed, ...hints]) {
    expect(accepted.has(option)).toBe(true);
  }
  // What a reachable, joinable system server needs today (#1055 B2, B4, B5, B7). No --remote-listen: devices join
  // and connect through the web port, and a direct device port is optional (Q15, #1053).
  // No --listen: 443 belongs to the edge (D537), so the server keeps its default local listener behind a passthrough.
  // Two firewall rules: server init's host table drops all input it was not told to open, and opens only the listeners
  // it runs itself (not 443), so sshd's port and the passthrough's 443 each need one.
  expect(printed).toEqual(["system", "public-origin", "tls-cert", "tls-key", "host-firewall-allow", "host-firewall-allow"]);
  expect(hints).toEqual(["dry-run", "host-firewall-allow", "host-firewall-allow"]);
  const main = await readFile(resolve(REPO_ROOT, "crates/infraternal/src/main.rs"), "utf8");
  expect(main).toContain("SocketAddr::from(([127, 0, 0, 1], 7443))");
  expect(script).toContain("The server listens on 127.0.0.1:7443. A reverse proxy in front must pass TCP\nport 443 through to it by name, without decrypting; the second --host-firewall-allow\nopens port 443 for it");
  // The firewall rule has the four fields the code parses: INTERFACE,SOURCE,tcp|udp,PORT.
  expect(line![1]).toMatch(/--host-firewall-allow '\*,\*,tcp,\$ssh_port' \\\\\n  --host-firewall-allow '\*,\*,tcp,443$/);
});
