// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The standalone site's own checks (#339, D388): the old flat docs addresses must keep working now that the user pages live under
 * `/docs/user/`, the three audiences' folders must never be replaced by a redirect, and the text index and search button are written.
 */
import { expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CURL_HTTPS, SERVER_INIT_COMMAND } from "./install-release";
import { buildSite, MANUAL_CHECK, writeFlatRedirects } from "./site-build";
import { escapeHtml } from "./site-chrome";

test("old flat /docs/<page>/ addresses redirect to /docs/user/, and audience folders stay real pages", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    const site = join(out, "site");
    await buildSite({ out: site });
    const page = await readFile(join(site, "docs", "terminal", "multiplexer", "index.html"), "utf8");
    expect(page).toContain('<meta http-equiv="refresh" content="0; url=/docs/user/terminal/multiplexer/">');
    expect(page).toContain('location.replace("/docs/user/terminal/multiplexer/"+location.hash)');
    // A page's former address goes to its home in one hop, not through the previous redirect.
    const former = await readFile(join(site, "docs", "multiplexer", "index.html"), "utf8");
    expect(former).toContain('content="0; url=/docs/user/terminal/multiplexer/"');
    for (const audience of ["user", "admin", "dev"]) expect(await readFile(join(site, "docs", audience, "index.html"), "utf8")).not.toContain("http-equiv=\"refresh\"");
  } finally { await rm(out, { recursive: true, force: true }); }
});

/** A fake index entry: only the slug matters to the refusal, which happens before anything is written. */
const entry = (slug: string) => ({ slug, title: slug, summary: "x.", headings: [] });

test("a user page named like an audience is refused, at the top of a path or nested", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    for (const name of ["user", "admin", "dev", "admin/keys", "dev/internals"]) {
      await expect(writeFlatRedirects(out, [entry("index"), entry(name)])).rejects.toThrow(/would take the address of an audience/);
    }
    // The refusal comes first: nothing was written for the refused page.
    expect(await readdir(out)).toEqual([]);
  } finally { await rm(out, { recursive: true, force: true }); }
});

test("a section address redirects, and the admin and dev trees are left untouched by the redirects", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    const site = join(out, "site");
    await buildSite({ out: site });
    const docs = join(site, "docs");
    // /docs/terminal/ is a section's overview: it lands on the section's home under /docs/user/.
    const section = await readFile(join(docs, "terminal", "index.html"), "utf8");
    expect(section).toContain('<meta http-equiv="refresh" content="0; url=/docs/user/terminal/">');
    expect(section).toContain('location.replace("/docs/user/terminal/"+location.hash)');
    // Every file under the admin and dev trees is a real page, a fragment or an index: none is a redirect page.
    for (const audience of ["admin", "dev"]) {
      const files = (await readdir(join(docs, audience), { recursive: true })).filter((file) => file.endsWith("index.html"));
      expect(files.length).toBeGreaterThan(1);
      for (const file of files) expect(await readFile(join(docs, audience, file), "utf8")).not.toContain("http-equiv");
    }
    // And the redirects wrote nothing under the stand-in pages' flat addresses, which belong to no user page.
    for (const flat of ["updating-a-server", "command-line", "architecture"]) expect(await readdir(docs)).not.toContain(flat);
  } finally { await rm(out, { recursive: true, force: true }); }
});

test("every docs tree writes search.json, and every page of the site has the search button for all three guides", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    const site = join(out, "site");
    await buildSite({ out: site });
    for (const audience of ["user", "admin", "dev"]) {
      const { pages } = JSON.parse(await readFile(join(site, "docs", audience, "search.json"), "utf8")) as { pages: { slug: string; sections: { text: string }[] }[] };
      expect(pages.length).toBeGreaterThan(1);
      expect(pages.every((page) => page.sections.length > 0)).toBe(true);
    }
    for (const page of ["", "install", "docs/user", "docs/admin/updating-a-server"]) {
      const html = await readFile(join(site, page, "index.html"), "utf8");
      expect(html).toContain('<button class="bar-kbd" type="button" data-search="/docs/user /docs/admin /docs/dev"');
    }
    expect(await readFile(join(site, "404.html"), "utf8")).toContain("data-search=");
  } finally { await rm(out, { recursive: true, force: true }); }
});

test("/install serves the shell entry point and keeps the browser installer", async () => {
  const request = (path: string, accept: string) => ({
    request: new Request(`https://infraternal.com${path}`, { headers: { accept } }),
    next: () => new Response("Browser install page"),
  });
  const route = new URL("../website/functions/install.js", import.meta.url);
  const { onRequestGet } = await import(route.href) as {
    onRequestGet(context: ReturnType<typeof request>): Response;
  };
  const shell = onRequestGet(request("/install", "*/*"));
  expect(shell.status).toBe(307);
  expect(shell.headers.get("Location")).toBe("https://infraternal.com/install.sh");
  expect(shell.headers.get("Vary")).toBe("Accept");
  expect(onRequestGet(request("/install", "text/html")).headers.get("Location")).toBe("https://infraternal.com/install/");
  expect(await onRequestGet(request("/install/", "text/html")).text()).toBe("Browser install page");
});

test("the install page shows the server init command the installer prints (#1055)", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    const site = join(out, "site");
    await buildSite({ out: site });
    const html = await readFile(join(site, "install", "index.html"), "utf8");
    expect(html).toContain(escapeHtml(SERVER_INIT_COMMAND));
    expect(html).toContain(escapeHtml(MANUAL_CHECK));
    expect(html).not.toContain("--ignore-missing");
    expect(html).not.toContain("chmod +x infraternal");
    expect(html).toContain("sudo infraternal server setup-token");
    // The same options, in the same order, as the line install.sh prints.
    const script = await readFile(join(import.meta.dirname, "../../scripts/release/install.sh"), "utf8");
    const printed = /init_line="\$\{as_root\}\$dir\/infraternal server init([\s\S]*?)'"\n/.exec(script);
    expect(printed).not.toBeNull();
    const options = (text: string) => [...text.matchAll(/--[a-z][a-z-]*/g)].map((match) => match[0]);
    expect(options(SERVER_INIT_COMMAND)).toEqual(options(printed![1]!));
    expect(SERVER_INIT_COMMAND).toContain("--host-firewall-allow '*,*,tcp,22' \\\n  --host-firewall-allow '*,*,tcp,443'");
  } finally { await rm(out, { recursive: true, force: true }); }
});

test("the by-hand check on the install page passes a whole signed release and stops on a missing, changed or cut-off file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "manual-check-"));
  try {
    const sh = (command: string, cwd = dir) => Bun.spawnSync(["sh", "-ec", command], { cwd, stdout: "pipe", stderr: "pipe" });
    // The published block runs as a person pastes it: plain `sh -c`, no `-e` to stop it at a failure.
    const check = (cwd = dir) => Bun.spawnSync(["sh", "-c", MANUAL_CHECK], { cwd, stdout: "pipe", stderr: "pipe" });
    // A release folder like the site links: six files, the list signed with a key the allowed_signers file names.
    const files: Record<string, string | Buffer> = {
      infraternal: "program",
      "infraternal-web.tar": "web app",
      VERSION: "1.4.0\n",
      "SHA256SUMS.csig": Buffer.alloc(3373, 1),
    };
    for (const [name, body] of Object.entries(files)) await Bun.write(join(dir, name), body);
    expect(sh("sha256sum VERSION infraternal infraternal-web.tar > SHA256SUMS").exitCode).toBe(0);
    expect(sh("ssh-keygen -q -t ed25519 -N '' -f key && ssh-keygen -q -Y sign -f key -n infraternal-release SHA256SUMS").exitCode).toBe(0);
    expect(sh(`printf 'release@infraternal.com %s\\n' "$(cut -d' ' -f1-2 key.pub)" > allowed_signers`).exitCode).toBe(0);
    const passed = check();
    expect(passed.exitCode).toBe(0);
    expect(passed.stdout.toString()).toContain("VERSION: OK\ninfraternal: OK\ninfraternal-web.tar: OK\nAll six files check out\n");

    const fails = async (change: string) => {
      const copy = join(dir, "copy");
      expect(sh(`rm -rf copy && mkdir copy && cp infraternal infraternal-web.tar VERSION SHA256SUMS SHA256SUMS.sig SHA256SUMS.csig allowed_signers copy/ && cd copy && ${change}`).exitCode).toBe(0);
      const failed = check(copy);
      expect(failed.exitCode).not.toBe(0);
      expect(failed.stdout.toString()).not.toContain("All six files check out");
    };
    await fails("rm infraternal-web.tar");
    await fails("rm SHA256SUMS.csig");
    await fails("printf changed > infraternal-web.tar");
    await fails("printf changed >> SHA256SUMS");
    await fails("head -c 3372 SHA256SUMS.csig > short && mv short SHA256SUMS.csig");
    // A list signed without the web app: the other two still match, but the archive would go unchecked.
    await fails("grep -v 'infraternal-web.tar$' SHA256SUMS > list && mv list SHA256SUMS && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f ../key -n infraternal-release SHA256SUMS");
    // A malformed signed row that still ends in the web app's name: the old count took it as the third name and
    // sha256sum checked only the other two.
    await fails("sed 's/^[0-9a-f]*  infraternal-web\\.tar$/bad  infraternal-web.tar/' SHA256SUMS > list && mv list SHA256SUMS && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f ../key -n infraternal-release SHA256SUMS");
    // The same valid row twice: one name with two rows must be refused, not collapsed or checked twice.
    await fails("grep '  infraternal-web\\.tar$' SHA256SUMS > row && cat row >> SHA256SUMS && rm row SHA256SUMS.sig && ssh-keygen -q -Y sign -f ../key -n infraternal-release SHA256SUMS");
    // A signed extra row that escapes the release folder, both forms the installer refuses: every row is checked
    // before the three required rows are selected.
    await fails(`printf '%s  ../VERSION\\n' "$(printf escaped | sha256sum | cut -d' ' -f1)" >> SHA256SUMS && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f ../key -n infraternal-release SHA256SUMS`);
    await fails(`printf '%s  /VERSION\\n' "$(printf absolute | sha256sum | cut -d' ' -f1)" >> SHA256SUMS && rm SHA256SUMS.sig && ssh-keygen -q -Y sign -f ../key -n infraternal-release SHA256SUMS`);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the install page resolves releases dynamically without hardcoded versions, placeholder links, or pushing edge", async () => {
  const out = await mkdtemp(join(tmpdir(), "site-"));
  try {
    const site = join(out, "site");
    await buildSite({ out: site });
    const landing = await readFile(join(site, "index.html"), "utf8");
    const html = await readFile(join(site, "install", "index.html"), "utf8");
    expect(html).toContain('data-install-page data-site-origin="https://infraternal.com"');
    // Both landing and /install/ advertise the installer URL on Pages, fetched with the HTTPS-only download words
    // (#1080), and that exact file is built into the site output.
    const advertisedCommand = new RegExp(`${escapeHtml(CURL_HTTPS).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} (https://[^\\s<]+) \\| sh`);
    for (const pageHtml of [landing, html]) {
      const match = advertisedCommand.exec(pageHtml);
      expect(match).not.toBeNull();
      const advertised = new URL(match![1]!);
      expect(advertised.origin).toBe("https://infraternal.com");
      const published = await readFile(join(site, advertised.pathname.replace(/^\/+/, "")), "utf8");
      expect(published).toContain("ssh-keygen -Y verify");
    }
    expect(JSON.parse(await readFile(join(site, "_routes.json"), "utf8"))).toEqual({
      version: 1, include: ["/releases/*", "/install"], exclude: ["/releases/"],
    });
    expect(html).toContain('href="/allowed_signers"');
    const publishedSigners = await readFile(join(site, "allowed_signers"), "utf8");
    expect(publishedSigners).toContain('namespaces="infraternal-release"');
    expect(html).not.toContain("/releases/latest");
    expect(html).not.toContain("Placeholder links");
    expect(html).not.toContain("edge-");
    expect(html).not.toContain("--channel edge");
    const bundle = await readFile(join(site, "docs", "install-links.js"), "utf8");
    expect(bundle).toContain("infraternal-release");
  } finally { await rm(out, { recursive: true, force: true }); }
});

/** Runs `bun run site-build.ts <out> [extra]` with exactly `env` and returns its exit code, stderr and the folder it was given. */
async function siteCommand(extra: string[], env: Record<string, string>): Promise<{ code: number; stderr: string; out: string }> {
  const out = join(await mkdtemp(join(tmpdir(), "site-cli-")), "site");
  const proc = Bun.spawn(["bun", "run", "site-build.ts", out, ...extra], {
    cwd: import.meta.dirname, env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...env }, stdout: "pipe", stderr: "pipe",
  });
  const [code, stderr] = await Promise.all([proc.exited, new Response(proc.stderr).text()]);
  return { code, stderr, out };
}

test("the site command stops without an Apple team, names the way out and writes nothing (#725)", async () => {
  const result = await siteCommand([], {});
  try {
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("INFRATERNAL_APPLE_TEAM_ID");
    expect(result.stderr).toContain("--without-mac-install");
    expect(existsSync(result.out)).toBe(false);
  } finally { await rm(join(result.out, ".."), { recursive: true, force: true }); }
});

test("the site command writes the team into install.sh, or leaves the placeholder for a review copy (#725)", async () => {
  const published = await siteCommand([], { INFRATERNAL_APPLE_TEAM_ID: "STANDIN123" });
  const review = await siteCommand(["--without-mac-install"], {});
  try {
    expect(published.code).toBe(0);
    const shell = await readFile(join(published.out, "install.sh"), "utf8");
    expect(shell).toContain('apple_team="STANDIN123"');
    expect(shell).not.toContain("@INFRATERNAL_APPLE_TEAM_ID@");
    expect(published.stderr).not.toContain("STANDIN123");
    expect(review.code).toBe(0);
    expect(await readFile(join(review.out, "install.sh"), "utf8")).toContain("@INFRATERNAL_APPLE_TEAM_ID@");
  } finally {
    await rm(join(published.out, ".."), { recursive: true, force: true });
    await rm(join(review.out, ".."), { recursive: true, force: true });
  }
});
