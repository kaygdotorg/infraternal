// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The production-build gate for the mock private path (#893) and the updates double (#935): it passes a clean build, fails
 * a build where any sign of either leaked, and its list stays in step with the preview modules' markers.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findMockPathLeaks, MOCK_PATH_SIGNS } from "./mock-path-gate";

/** Folders made by a test, removed after it. */
const made: string[] = [];

afterEach(async () => {
  for (const dir of made.splice(0)) await rm(dir, { recursive: true, force: true });
});

/** A small build folder: an entry, a nested chunk, a page and a binary file, with `chunk` as the nested chunk's text. */
async function build(chunk: string): Promise<string> {
  const dist = await mkdtemp(join(tmpdir(), "mock-path-gate-"));
  made.push(dist);
  await mkdir(join(dist, "search"));
  await writeFile(join(dist, "main-abc.js"), "export const x = 1;");
  await writeFile(join(dist, "search", "chunk-1.js"), chunk);
  await writeFile(join(dist, "index.html"), "<!doctype html><script src=./main-abc.js></script>");
  await writeFile(join(dist, "a.wasm"), new Uint8Array([0, 97, 115, 109]));
  return dist;
}

describe("mock private path gate", () => {
  test("a clean build passes", async () => {
    expect(await findMockPathLeaks(await build("fetch('/v1/mesh/browser-lease')"))).toEqual([]);
  });

  test("each sign that leaks fails the build and names the file", async () => {
    for (const sign of MOCK_PATH_SIGNS) {
      const dist = await build(`const a = ${JSON.stringify(sign)};`);
      expect(await findMockPathLeaks(dist)).toEqual([{ file: "search/chunk-1.js", sign }]);
    }
  });

  test("the command exits 1 on a doctored build and 0 on a clean one", async () => {
    const doctored = await build(`headers: {"X-Infraternal-Mock-Path": "${MOCK_PATH_SIGNS[0]}"}`);
    const failed = Bun.spawnSync(["bun", "run", join(import.meta.dir, "mock-path-gate.ts"), doctored], { stderr: "pipe" });
    expect(failed.exitCode).toBe(1);
    expect(failed.stderr.toString()).toContain(`search/chunk-1.js contains "${MOCK_PATH_SIGNS[0]}"`);
    const clean = Bun.spawnSync(["bun", "run", join(import.meta.dir, "mock-path-gate.ts"), await build("")]);
    expect(clean.exitCode).toBe(0);
  });

  test("the own-device probe and every import of the preview module stay inside what the gate and the build cover", async () => {
    const source = await readFile(join(import.meta.dir, "src", "mock-private-path.preview.ts"), "utf8");
    // The Console's own-device check sends only the probe, whose address is a sign: if it leaked, the gate would see it.
    const probeCheck = source.slice(source.indexOf("export async function previewOwnDevice"));
    expect(probeCheck.slice(0, probeCheck.indexOf("\n}\n"))).toContain("(probing ??= probe())");
    expect(source.slice(source.indexOf("async function probe()"))).toContain(`fetch("${MOCK_PATH_SIGNS[1]}"`);
    // Production builds turn the module into a stand-in that exports every name its importers read as `undefined`.
    const build = await readFile(join(import.meta.dir, "build.ts"), "utf8");
    for (const name of ["previewPrivatePath", "previewOwnDevice"]) expect(build).toContain(`export const ${name} = undefined;`);
    // Each importer's path is one the build's leave-out filter matches.
    const filter = /builder\.onResolve\(\{ filter: (\/.*\/) \}, \(args\) => \(\{ path: args\.path, namespace: "left-out" \}\)\)/.exec(build)?.[1];
    expect(filter).toBeDefined();
    const leaveOut = new RegExp(filter!.slice(1, -1));
    // Every importer in src/, found by scanning, not listed: a new one at another depth fails here until the filter matches it.
    const importers: string[] = [];
    for await (const file of new Bun.Glob("src/**/*.ts").scan({ cwd: import.meta.dir })) {
      if (file.endsWith(".test.ts") || file.endsWith("mock-private-path.preview.ts")) continue;
      const text = await readFile(join(import.meta.dir, file), "utf8");
      for (const match of text.matchAll(/from "((?:\.\.?\/)+(?:[\w-]+\/)*mock-private-path\.preview)"/g)) importers.push(`${file} ${match[1]}`);
    }
    expect(importers.length).toBeGreaterThanOrEqual(2);
    for (const entry of importers) expect(leaveOut.test(entry.split(" ")[1]!), entry).toBe(true);
  });

  test("the first sign is the preview module's marker", async () => {
    const source = await readFile(join(import.meta.dir, "src", "mock-private-path.preview.ts"), "utf8");
    expect(source).toContain(`export const MOCK_PATH_MARKER = "${MOCK_PATH_SIGNS[0]}";`);
    const double = await readFile(join(import.meta.dir, "test", "private-path-double.ts"), "utf8");
    for (const sign of MOCK_PATH_SIGNS.slice(1, 3)) expect(source.includes(sign) || double.includes(sign)).toBe(true);
  });

  test("the updates double carries its marker, and the build leaves out every import of it (#935)", async () => {
    const source = await readFile(join(import.meta.dir, "src", "canvas", "updates", "double.preview.ts"), "utf8");
    expect(source).toContain(`export const UPDATES_DOUBLE_MARKER = "${MOCK_PATH_SIGNS[3]}";`);
    const build = await readFile(join(import.meta.dir, "build.ts"), "utf8");
    expect(build).toContain("export const previewUpdatesSource = undefined;");
    const filter = /builder\.onResolve\(\{ filter: (\/.*\/) \}, \(args\) => \(\{ path: args\.path, namespace: "left-out" \}\)\)/.exec(build)?.[1];
    const leaveOut = new RegExp(filter!.slice(1, -1));
    const importers: string[] = [];
    for await (const file of new Bun.Glob("src/**/*.ts").scan({ cwd: import.meta.dir })) {
      if (file.endsWith(".test.ts") || file.endsWith("double.preview.ts")) continue;
      const text = await readFile(join(import.meta.dir, file), "utf8");
      for (const match of text.matchAll(/from "((?:\.\.?\/)+(?:[\w-]+\/)*updates\/double\.preview)"/g)) importers.push(`${file} ${match[1]}`);
    }
    expect(importers.length).toBeGreaterThanOrEqual(1);
    for (const entry of importers) expect(leaveOut.test(entry.split(" ")[1]!), entry).toBe(true);
  });
});
