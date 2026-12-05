/** Verifies build compression against the real codecs and excludes compressed binary formats. */
import { test, expect } from "bun:test";
import { access, chmod, cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, brotliDecompressSync } from "node:zlib";
import { precompress } from "./precompress";

/** The Nix store supplies read-only assets, but the copied tree must accept both sidecars. */
test("precompress writes sidecars for staged Nix search assets", async () => {
  const root = await mkdtemp(join(tmpdir(), "search-assets-"));
  const store = join(root, "store");
  const staged = join(root, "staged");
  const dist = join(root, "dist");
  const name = "infraternal_search.js";
  try {
    await mkdir(store);
    const source = Buffer.from("export const search = 'example';\n".repeat(100));
    await writeFile(join(store, name), source, { mode: 0o444 });
    await chmod(store, 0o555);

    const script = join(import.meta.dir, "../../nix/stage-search-assets.sh");
    const stage = Bun.spawnSync(["bash", script, store, staged], { stderr: "inherit" });
    expect(stage.exitCode).toBe(0);
    await mkdir(dist);
    await cp(staged, join(dist, "search"), { recursive: true });
    await precompress(dist);

    expect(gunzipSync(await readFile(join(dist, "search", `${name}.gz`)))).toEqual(source);
    expect(brotliDecompressSync(await readFile(join(dist, "search", `${name}.br`)))).toEqual(source);
  } finally {
    // The fixture owner can reset directory modes to remove the read-only copies.
    for (const directory of [store, staged, join(dist, "search")]) {
      await chmod(directory, 0o700).catch(() => {});
    }
    await rm(root, { recursive: true, force: true });
  }
});

test("text sidecars round-trip deterministically; compressed formats remain identity", async () => {
  const root = `../../target/precompress-test-${process.pid}`;
  await mkdir(`${root}/fonts`, { recursive: true });
  try {
    const source = Buffer.from("const repeated = 'transfer budget';\n".repeat(1000));
    await writeFile(`${root}/chunk-12345678.js`, source);
    await writeFile(`${root}/index.html`, source);
    await writeFile(`${root}/fonts/font.woff2`, source);
    await writeFile(`${root}/image.png`, source);
    await writeFile(`${root}/archive.gz`, source);
    await precompress(root);
    const gzip = await readFile(`${root}/chunk-12345678.js.gz`);
    const brotli = await readFile(`${root}/chunk-12345678.js.br`);
    expect(gunzipSync(gzip)).toEqual(source);
    expect(brotliDecompressSync(brotli)).toEqual(source);
    expect(gzip.length).toBeLessThan(source.length);
    expect(brotli.length).toBeLessThan(gzip.length);
    expect(await readFile(`${root}/index.html.br`)).toEqual(brotli);
    for (const path of ["fonts/font.woff2", "image.png", "archive.gz"]) {
      for (const encoding of ["gz", "br"]) {
        await expect(access(`${root}/${path}.${encoding}`)).rejects.toThrow();
      }
    }
    await precompress(root);
    expect(await readFile(`${root}/chunk-12345678.js.gz`)).toEqual(gzip);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
