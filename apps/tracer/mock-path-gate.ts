// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Fails when the test double's private terminal path reaches a production build (#893, D422, D491).
 *
 * The preview build carries a fake end for the private path (`src/mock-private-path.preview.ts`) so terminals open
 * against the test double. In a production build `build.ts` resolves that module to an empty one. This gate reads every
 * text file of a build and fails if any of {@link MOCK_PATH_SIGNS} appears: the module's marker, or the addresses only
 * the double serves. A leak would mean a production page that could talk to a fake device.
 *
 * Usage: `bun run mock-path-gate.ts [dist]` after a production `bun run build` (the default folder is `TRACER_DIST` or
 * `dist`). Exits 1 and names each file and sign it finds. `scripts/verify.d/ts.sh` runs it after the transfer budget.
 */
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

/**
 * The strings that only the preview path contains. The first is `MOCK_PATH_MARKER` in `src/mock-private-path.preview.ts`
 * (written out here, not imported: importing it would put the marker into whatever bundles this gate). Keep the two in
 * step; `mock-path-gate.test.ts` checks that they are. The last is `UPDATES_DOUBLE_MARKER` in
 * `src/canvas/updates/double.preview.ts`, the preview-only updates source (#935).
 */
export const MOCK_PATH_SIGNS = ["infraternal-mock-private-path-v1", "/__mock/private-path", "/__mock/private-relay", "infraternal-updates-double-v1"] as const;

/** Build files that can hold code or text; compressed copies, images, fonts and WebAssembly are skipped. */
const TEXT_FILE = /\.(js|mjs|html|json|css|webmanifest|txt|md)$/;

/** One sign found in one file. */
export interface MockPathLeak {
  /** The file, relative to the build folder. */
  file: string;
  /** The sign it contains. */
  sign: string;
}

/** Every sign found in the text files under `dist`, in file order. An empty list means the build is clean. */
export async function findMockPathLeaks(dist: string): Promise<MockPathLeak[]> {
  const leaks: MockPathLeak[] = [];
  const files = (await readdir(dist, { recursive: true, withFileTypes: true }))
    .filter((entry) => entry.isFile() && TEXT_FILE.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort();
  for (const path of files) {
    const text = await readFile(path, "utf8");
    for (const sign of MOCK_PATH_SIGNS) if (text.includes(sign)) leaks.push({ file: path.slice(dist.length).replace(/^\/+/, ""), sign });
  }
  return leaks;
}

if (import.meta.main) {
  const dist = process.argv[2] ?? process.env.TRACER_DIST ?? "dist";
  const leaks = await findMockPathLeaks(dist);
  if (leaks.length > 0) {
    for (const leak of leaks) console.error(`mock private path in the production build: ${leak.file} contains "${leak.sign}"`);
    process.exit(1);
  }
  console.log(`mock private path: none in ${dist}`);
}
