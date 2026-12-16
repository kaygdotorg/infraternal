// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The printed install download refuses to leave HTTPS (#1080), checked with the real `curl` against local servers.
 *
 * A throwaway HTTPS server answers the installer address with a redirect to a plain-HTTP server on loopback, which
 * stands in for a network attacker's downgrade. The download words every printed command starts with
 * ({@link CURL_HTTPS}) must fail without ever reaching that server. A control run with curl's defaults follows the
 * same redirect, so the test proves the trap is live rather than passing because nothing redirected.
 *
 * The TLS certificate is made fresh for each run by {@link testCertificate} and handed to curl with `--cacert`, so the
 * download keeps full certificate checks. `HOME` and `CURL_HOME` point at the scratch folder so no `.curlrc` of the
 * person running the tests applies to the control run.
 *
 * Each of `--proto '=https'` and `--proto-redir '=https'` alone already stops this downgrade (curl never lets
 * `--proto-redir` widen `--proto`), so this test turns red only when both go. The text pin in install-release.test.ts
 * catches either one going, and the last test here keeps every other copy of the words the same.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CURL_HTTPS } from "./install-release";
import { testCertificate } from "./test/tls-cert";

/** The run's scratch folder: the certificate, and the `HOME` curl runs with. */
let dir = "";
/** The HTTPS server: it answers `/install.sh` with a redirect to {@link plain}, and anything else with a script. */
let secure: ReturnType<typeof Bun.serve> | undefined;
/** The plain-HTTP trap on loopback, standing in for a network attacker's downgrade. */
let plain: ReturnType<typeof Bun.serve> | undefined;
/** How many requests reached {@link plain}; each test resets it first. */
let plainHits = 0;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "install-curl-"));
  const cert = testCertificate(join(dir, "cert"));
  plain = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch() {
      plainHits += 1;
      return new Response("echo downgraded\n");
    },
  });
  const downgrade = `http://127.0.0.1:${plain.port}/install.sh`;
  secure = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    tls: {
      cert: readFileSync(join(cert.dir, "cert.pem"), "utf8"),
      key: readFileSync(join(cert.dir, "key.pem"), "utf8"),
    },
    fetch(request) {
      const { pathname } = new URL(request.url);
      if (pathname === "/install.sh") return new Response(null, { status: 302, headers: { Location: downgrade } });
      return new Response("echo checked installer\n");
    },
  });
});

afterAll(() => {
  void secure?.stop(true);
  void plain?.stop(true);
  rmSync(dir, { recursive: true, force: true });
});

/**
 * Runs `words` (shell words, as a person would paste them) against `path` on the HTTPS server, with the run's own
 * certificate trusted. Spawned without waiting synchronously, so the servers in this process keep answering.
 */
async function download(words: string, path: string): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const url = `https://127.0.0.1:${secure!.port}${path}`;
  const proc = Bun.spawn(["sh", "-c", `${words} --cacert "$CERT" "$URL"`], {
    stdout: "pipe",
    stderr: "pipe",
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, CURL_HOME: dir, CERT: join(dir, "cert", "cert.pem"), URL: url },
  });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { exitCode, stdout, stderr };
}

test("the printed download fetches an HTTPS installer with the run's certificate", async () => {
  expect(await download(CURL_HTTPS, "/checked.sh")).toEqual({ exitCode: 0, stdout: "echo checked installer\n", stderr: "" });
});

test("curl's defaults follow a redirect to plain HTTP, so the trap below is live", async () => {
  plainHits = 0;
  const result = await download("curl -qfsSL", "/install.sh");
  expect({ exitCode: result.exitCode, stdout: result.stdout, plainHits }).toEqual({ exitCode: 0, stdout: "echo downgraded\n", plainHits: 1 });
});

test("the printed download refuses a redirect from HTTPS to plain HTTP and never reaches it", async () => {
  plainHits = 0;
  const result = await download(CURL_HTTPS, "/install.sh");
  // curl exits 1 (CURLE_UNSUPPORTED_PROTOCOL) when a redirect names a protocol it is not allowed to use.
  expect({ exitCode: result.exitCode, stdout: result.stdout, plainHits }).toEqual({ exitCode: 1, stdout: "", plainHits: 0 });
  expect(result.stderr).toContain("Protocol");
});

/** The repository root, for the copies of the download words outside this app. */
const ROOT = resolve(import.meta.dirname, "../..");

/** Docs folders that record history or other products rather than commands to run, so they may quote older lines. */
const HISTORY_DOCS = ["docs/research/", "docs/design/", "docs/superpowers/"];

/**
 * Whether a docs line runs `curl` as a download a reader could be steered by: it follows redirects (`-L` in any
 * short-option group, or `--location`), pipes into a shell, or saves to a file (`-o`, `-O`, `--output`,
 * `--remote-name`). Saving to `/dev/null`, as a certificate check does, keeps nothing and is not a download.
 */
function isDocsDownload(line: string): boolean {
  if (!/(^|[\s`(;&|])curl\s/.test(line)) return false;
  const kept = line.replace(/\s(-o|--output)\s+\/dev\/null\b/g, " ");
  return (
    /\s-[A-Za-z]*L/.test(kept) ||
    /\s--location\b/.test(kept) ||
    /\|\s*(sudo\s+)?(sh|bash|zsh)\b/.test(kept) ||
    /\s-[A-Za-z]*[oO]/.test(kept) ||
    /\s--(output|remote-name)\b/.test(kept)
  );
}

test("the docs download matcher catches every way a line can fetch and run or keep a file", () => {
  for (const line of [
    "curl -fsSL https://infraternal.com/install.sh | sh",
    "curl --location -fsS https://infraternal.com/install.sh",
    "curl -fsS -L https://infraternal.com/install.sh",
    "curl --proto '=https' -fsSL https://infraternal.com/install.sh",
    "curl -fsS https://infraternal.com/install.sh | sh",
    "curl -fsS https://infraternal.com/install.sh | sudo bash -s -- --root",
    "  sudo curl -fsSLo \"$f\" \"$b/$f\"",
    "curl -fsS -o install.sh https://infraternal.com/install.sh",
    "curl -fsS --output install.sh https://infraternal.com/install.sh",
    "curl -fsS -O https://infraternal.com/install.sh",
    "curl -fsS --remote-name https://infraternal.com/install.sh",
  ]) {
    expect(isDocsDownload(line), line).toBe(true);
  }
  for (const line of [
    "curl -sSv -o /dev/null https://infra.example.org/ 2>&1 | grep -E 'subject:|issuer:'",
    "curl -sv https://mesh-staging.infraternal.com/healthz",
    "sudo apt-get update && sudo apt-get install curl openssh-client nftables",
  ]) {
    expect(isDocsDownload(line), line).toBe(false);
  }
});

test("every copy of the printed download uses the same HTTPS-only words", async () => {
  // The commands `up` prints are built from the Rust copy of the words at compile time.
  const rust = await readFile(join(ROOT, "crates/infraternal/src/printed_curl.rs"), "utf8");
  // The macro body itself: the Rust test that pins the words repeats them, so a bare search could match that instead.
  expect(rust).toContain(`macro_rules! curl_https {\n    () => {\n        "${CURL_HTTPS}"\n    };\n}`);

  // The installer's usage lines.
  const installer = await readFile(join(ROOT, "scripts/release/install.sh"), "utf8");
  const usage = installer.split("\n").filter((line) => /^#\s+curl\b/.test(line));
  expect(usage.length).toBeGreaterThan(0);
  for (const line of usage) expect(line).toStartWith(`#   ${CURL_HTTPS} `);

  // Every download in the docs ({@link isDocsDownload}).
  const downloads: string[] = [];
  for await (const path of new Bun.Glob("docs/**/*.md").scan({ cwd: ROOT })) {
    if (HISTORY_DOCS.some((prefix) => path.startsWith(prefix))) continue;
    const text = await readFile(join(ROOT, path), "utf8");
    for (const line of text.split("\n")) {
      if (isDocsDownload(line)) downloads.push(`${path}: ${line.trim()}`);
    }
  }
  expect(downloads.length).toBeGreaterThanOrEqual(4);
  expect(downloads.filter((line) => !line.includes(`${CURL_HTTPS} `))).toEqual([]);
});
